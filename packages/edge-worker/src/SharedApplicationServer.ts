import { randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { CloudflareTunnelClient } from "cyrus-cloudflare-tunnel-client";
import Fastify, { type FastifyInstance } from "fastify";

/**
 * OAuth callback state for tracking flows
 */
export interface OAuthCallback {
	resolve: (credentials: {
		linearToken: string;
		linearWorkspaceId: string;
		linearWorkspaceName: string;
	}) => void;
	reject: (error: Error) => void;
	id: string;
}

/**
 * Approval callback state for tracking approval workflows
 */
export interface ApprovalCallback {
	resolve: (approved: boolean, feedback?: string) => void;
	reject: (error: Error) => void;
	sessionId: string;
	createdAt: number;
}

/**
 * Shared application server that handles both webhooks and OAuth callbacks on a single port
 * Consolidates functionality from SharedWebhookServer and CLI OAuth server
 */
export class SharedApplicationServer {
	private app: FastifyInstance | null = null;
	private webhookHandlers = new Map<
		string,
		{
			secret: string;
			handler: (body: string, signature: string, timestamp?: string) => boolean;
		}
	>();
	// Legacy handlers for direct Linear webhook registration (deprecated)
	private linearWebhookHandlers = new Map<
		string,
		(req: IncomingMessage, res: ServerResponse) => Promise<void>
	>();
	private oauthCallbacks = new Map<string, OAuthCallback>();
	private oauthStates = new Map<
		string,
		{ createdAt: number; redirectUri?: string }
	>();
	private pendingApprovals = new Map<string, ApprovalCallback>();
	private port: number;
	private host: string;
	private isListening = false;
	private tunnelClient: CloudflareTunnelClient | null = null;
	private skipTunnel: boolean;

	constructor(
		port: number = 3456,
		host: string = "localhost",
		skipTunnel: boolean = false,
	) {
		this.port = port;
		this.host = host;
		this.skipTunnel = skipTunnel;
	}

	/**
	 * Get the base URL for the server (public URL if available, otherwise local URL)
	 */
	private getBaseUrl(): string {
		return process.env.CYRUS_BASE_URL || `http://${this.host}:${this.port}`;
	}

	/**
	 * Initialize the Fastify app instance (must be called before registering routes)
	 */
	initializeFastify(): void {
		if (this.app) {
			return; // Already initialized
		}

		this.app = Fastify({
			logger: false,
		});

		// Add OAuth authorize endpoint for self-hosted mode
		this.app.get("/oauth/authorize", async (request, reply) => {
			const query = request.query as { callback?: string };
			const callbackUrl = query.callback; // This is the CLI's localhost listener
			const clientId = process.env.LINEAR_CLIENT_ID;

			if (!clientId) {
				return reply
					.code(400)
					.send({ error: "LINEAR_CLIENT_ID not configured" });
			}

			if (!callbackUrl) {
				return reply.code(400).send({ error: "Missing callback parameter" });
			}

			// Generate state for CSRF protection
			const state = randomUUID();

			// Store state with expiration (10 minutes)
			this.oauthStates.set(state, {
				createdAt: Date.now(),
				redirectUri: callbackUrl,
			});

			// Clean up expired states
			const now = Date.now();
			for (const [stateKey, stateData] of this.oauthStates) {
				if (now - stateData.createdAt > 10 * 60 * 1000) {
					this.oauthStates.delete(stateKey);
				}
			}

			// Use the public URL for Linear's redirect
			const redirectUri = `${this.getBaseUrl()}/callback`;

			const scopes = [
				"read",
				"write",
				"issues:create",
				"comments:create",
				"app:assignable",
				"app:mentionable",
			];
			const linearAuthUrl = `https://linear.app/oauth/authorize?client_id=${clientId}&redirect_uri=${encodeURIComponent(redirectUri)}&response_type=code&state=${state}&scope=${scopes.join(",")}&actor=app&prompt=consent`;

			return reply.redirect(linearAuthUrl);
		});

		// Add OAuth callback endpoint for self-hosted mode
		this.app.get("/callback", async (request, reply) => {
			const query = request.query as {
				code?: string;
				error?: string;
				state?: string;
			};
			const { code, error, state } = query;

			if (error) {
				return reply.code(400).send({ error });
			}

			if (!code) {
				return reply.code(400).send({ error: "Missing code parameter" });
			}

			if (!state) {
				return reply.code(400).send({ error: "Missing state parameter" });
			}

			// Validate state
			const stateData = this.oauthStates.get(state);
			if (!stateData) {
				return reply.code(400).send({ error: "Invalid or expired state" });
			}
			this.oauthStates.delete(state);

			try {
				// Exchange code for token
				const clientId = process.env.LINEAR_CLIENT_ID;
				const clientSecret = process.env.LINEAR_CLIENT_SECRET;

				const tokenResponse = await fetch(
					"https://api.linear.app/oauth/token",
					{
						method: "POST",
						headers: { "Content-Type": "application/x-www-form-urlencoded" },
						body: new URLSearchParams({
							grant_type: "authorization_code",
							code,
							client_id: clientId || "",
							client_secret: clientSecret || "",
							redirect_uri: `${this.getBaseUrl()}/callback`,
						}),
					},
				);

				if (!tokenResponse.ok) {
					const errorText = await tokenResponse.text();
					throw new Error(`Token exchange failed: ${errorText}`);
				}

				const tokenData = (await tokenResponse.json()) as {
					access_token: string;
				};

				if (!tokenData.access_token) {
					throw new Error("Failed to obtain access token");
				}

				// Get workspace info
				const workspaceResponse = await fetch(
					"https://api.linear.app/graphql",
					{
						method: "POST",
						headers: {
							"Content-Type": "application/json",
							Authorization: `Bearer ${tokenData.access_token}`,
						},
						body: JSON.stringify({
							query: "query { organization { id name } }",
						}),
					},
				);

				if (!workspaceResponse.ok) {
					throw new Error("Failed to get workspace info");
				}

				const workspaceData = (await workspaceResponse.json()) as {
					data: { organization: { id: string; name: string } };
				};

				const credentials = {
					linearToken: tokenData.access_token,
					linearWorkspaceId: workspaceData.data.organization.id,
					linearWorkspaceName: workspaceData.data.organization.name,
				};

				// Resolve waiting internal callbacks (if any)
				for (const [id, callback] of this.oauthCallbacks) {
					callback.resolve(credentials);
					this.oauthCallbacks.delete(id);
				}

				// REDIRECT back to the CLI (localhost) with the token
				if (stateData.redirectUri) {
					const cliUrl = new URL(stateData.redirectUri);
					cliUrl.searchParams.set("token", credentials.linearToken);
					cliUrl.searchParams.set("workspaceId", credentials.linearWorkspaceId);
					cliUrl.searchParams.set(
						"workspaceName",
						credentials.linearWorkspaceName,
					);
					return reply.redirect(cliUrl.toString());
				}

				return reply.type("text/html").send(`
					<html>
						<body style="font-family: system-ui; text-align: center; padding-top: 50px;">
							<h1>✅ Authorization Successful</h1>
							<p>Cyrus is now connected to <strong>${credentials.linearWorkspaceName}</strong>.</p>
							<p>You can close this window and return to your terminal.</p>
						</body>
					</html>
				`);
			} catch (e) {
				return reply.code(500).send({ error: (e as Error).message });
			}
		});
	}

	/**
	 * Start the shared application server
	 */
	async start(): Promise<void> {
		if (this.isListening) {
			return; // Already listening
		}

		// Initialize Fastify if not already done
		this.initializeFastify();

		try {
			await this.app!.listen({
				port: this.port,
				host: this.host,
			});

			this.isListening = true;
			console.log(
				`🔗 Shared application server listening on http://${this.host}:${this.port}`,
			);

			// Start Cloudflare tunnel if CLOUDFLARE_TOKEN is set and tunnel is not skipped
			if (!this.skipTunnel && process.env.CLOUDFLARE_TOKEN) {
				await this.startCloudflareTunnel(process.env.CLOUDFLARE_TOKEN);
			}
		} catch (error) {
			this.isListening = false;
			throw error;
		}
	}

	/**
	 * Start Cloudflare tunnel and wait for 4 'connected' events
	 */
	private async startCloudflareTunnel(cloudflareToken: string): Promise<void> {
		return new Promise<void>((resolve, reject) => {
			let connectionCount = 0;
			const requiredConnections = 4;

			this.tunnelClient = new CloudflareTunnelClient(
				cloudflareToken,
				this.port,
			);

			// Listen for connection events (Cloudflare establishes 4 connections per tunnel)
			this.tunnelClient.on("connected", () => {
				connectionCount++;
				console.log(
					`🔗 Cloudflare tunnel connection ${connectionCount}/${requiredConnections} established`,
				);

				if (connectionCount === requiredConnections) {
					console.log("✅ Cloudflare tunnel fully connected and ready");
					resolve();
				}
			});

			// Listen for ready event to get tunnel URL
			this.tunnelClient.on("ready", (tunnelUrl: string) => {
				console.log(`🔗 Cloudflare tunnel URL: ${tunnelUrl}`);
			});

			// Listen for error events
			this.tunnelClient.on("error", (error: Error) => {
				console.error("❌ Cloudflare tunnel error:", error);
				reject(error);
			});

			// Listen for disconnect events
			this.tunnelClient.on("disconnect", (reason: string) => {
				console.log(`🔗 Cloudflare tunnel disconnected: ${reason}`);
			});

			// Start the tunnel
			this.tunnelClient.startTunnel().catch(reject);

			// Timeout after 30 seconds
			setTimeout(() => {
				if (connectionCount < requiredConnections) {
					reject(
						new Error(
							`Timeout waiting for Cloudflare tunnel (${connectionCount}/${requiredConnections} connections)`,
						),
					);
				}
			}, 30000);
		});
	}

	/**
	 * Stop the shared application server
	 */
	async stop(): Promise<void> {
		// Reject all pending approvals before shutdown
		for (const [sessionId, approval] of this.pendingApprovals) {
			approval.reject(new Error("Server shutting down"));
			console.log(
				`🔐 Rejected pending approval for session ${sessionId} due to shutdown`,
			);
		}
		this.pendingApprovals.clear();

		// Stop Cloudflare tunnel if running
		if (this.tunnelClient) {
			this.tunnelClient.disconnect();
			this.tunnelClient = null;
			console.log("🔗 Cloudflare tunnel stopped");
		}

		if (this.app && this.isListening) {
			await this.app.close();
			this.isListening = false;
			console.log("🔗 Shared application server stopped");
		}
	}

	/**
	 * Get the port number the server is listening on
	 */
	getPort(): number {
		return this.port;
	}

	/**
	 * Get the Fastify instance for registering routes
	 * Initializes Fastify if not already done
	 */
	getFastifyInstance(): FastifyInstance {
		this.initializeFastify();
		return this.app!;
	}

	/**
	 * Register a webhook handler for a specific token (LEGACY - deprecated)
	 * Supports two signatures:
	 * 1. For ndjson-client: (token, secret, handler)
	 * 2. For legacy direct registration: (token, handler) where handler takes (req, res)
	 *
	 * NOTE: New code should use LinearEventTransport which registers routes directly with Fastify
	 */
	registerWebhookHandler(
		token: string,
		secretOrHandler:
			| string
			| ((req: IncomingMessage, res: ServerResponse) => Promise<void>),
		handler?: (body: string, signature: string, timestamp?: string) => boolean,
	): void {
		if (typeof secretOrHandler === "string" && handler) {
			// ndjson-client style registration
			this.webhookHandlers.set(token, { secret: secretOrHandler, handler });
			console.log(
				`🔗 Registered webhook handler (proxy-style) for token ending in ...${token.slice(-4)}`,
			);
		} else if (typeof secretOrHandler === "function") {
			// Legacy direct registration
			this.linearWebhookHandlers.set(token, secretOrHandler);
			console.log(
				`🔗 Registered webhook handler (legacy direct-style) for token ending in ...${token.slice(-4)}`,
			);
		} else {
			throw new Error("Invalid webhook handler registration parameters");
		}
	}

	/**
	 * Unregister a webhook handler
	 */
	unregisterWebhookHandler(token: string): void {
		const hadProxyHandler = this.webhookHandlers.delete(token);
		const hadDirectHandler = this.linearWebhookHandlers.delete(token);
		if (hadProxyHandler || hadDirectHandler) {
			console.log(
				`🔗 Unregistered webhook handler for token ending in ...${token.slice(-4)}`,
			);
		}
	}

	/**
	 * Start OAuth flow and return promise that resolves when callback is received
	 */
	async startOAuthFlow(proxyUrl: string): Promise<{
		linearToken: string;
		linearWorkspaceId: string;
		linearWorkspaceName: string;
	}> {
		return new Promise<{
			linearToken: string;
			linearWorkspaceId: string;
			linearWorkspaceName: string;
		}>((resolve, reject) => {
			// Generate unique ID for this flow
			const flowId = Date.now().toString();

			// Store callback for this flow
			this.oauthCallbacks.set(flowId, { resolve, reject, id: flowId });

			// Check if we should use direct Linear OAuth (when self-hosting)
			const isExternalHost =
				process.env.CYRUS_HOST_EXTERNAL?.toLowerCase().trim() === "true";
			const useDirectOAuth = isExternalHost && process.env.LINEAR_CLIENT_ID;

			const callbackBaseUrl = `http://${this.host}:${this.port}`;
			let authUrl: string;

			if (useDirectOAuth) {
				// Use local OAuth authorize endpoint
				authUrl = `${callbackBaseUrl}/oauth/authorize?callback=${encodeURIComponent(`${callbackBaseUrl}/callback`)}`;
				console.log(`\n🔐 Using direct OAuth mode (CYRUS_HOST_EXTERNAL=true)`);
			} else {
				// Use proxy OAuth endpoint
				authUrl = `${proxyUrl}/oauth/authorize?callback=${encodeURIComponent(`${callbackBaseUrl}/callback`)}`;
			}

			console.log(`\n👉 Opening your browser to authorize with Linear...`);
			console.log(`If the browser doesn't open, visit: ${authUrl}`);

			// Timeout after 5 minutes
			setTimeout(
				() => {
					if (this.oauthCallbacks.has(flowId)) {
						this.oauthCallbacks.delete(flowId);
						reject(new Error("OAuth timeout"));
					}
				},
				5 * 60 * 1000,
			);
		});
	}

	/**
	 * Get the webhook URL
	 */
	getWebhookUrl(): string {
		return `http://${this.host}:${this.port}/webhook`;
	}

	/**
	 * Get the OAuth callback URL for registration with proxy
	 */
	getOAuthCallbackUrl(): string {
		return `http://${this.host}:${this.port}/callback`;
	}

	/**
	 * Register an approval request and get approval URL
	 */
	registerApprovalRequest(sessionId: string): {
		promise: Promise<{ approved: boolean; feedback?: string }>;
		url: string;
	} {
		// Clean up expired approvals (older than 30 minutes)
		const now = Date.now();
		for (const [key, approval] of this.pendingApprovals) {
			if (now - approval.createdAt > 30 * 60 * 1000) {
				approval.reject(new Error("Approval request expired"));
				this.pendingApprovals.delete(key);
			}
		}

		// Create promise for this approval request
		const promise = new Promise<{ approved: boolean; feedback?: string }>(
			(resolve, reject) => {
				this.pendingApprovals.set(sessionId, {
					resolve: (approved, feedback) => resolve({ approved, feedback }),
					reject,
					sessionId,
					createdAt: now,
				});
			},
		);

		// Generate approval URL
		const url = `http://${this.host}:${this.port}/approval?session=${encodeURIComponent(sessionId)}`;

		console.log(
			`🔐 Registered approval request for session ${sessionId}: ${url}`,
		);

		return { promise, url };
	}
}
