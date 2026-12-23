import { makeTip } from "../../lib/tips";

// Tips for main client registration fields — links to registering.mdx
export const tip = makeTip({
  client_name: "Human-readable name for the client, shown in the Admin UI and logs.",
  client_id: "Custom client ID. Auto-generated if omitted. Must be unique across all clients.",
  client_type: "Confidential: server-side apps that can keep a secret. Public: browser or mobile apps that cannot — no secret is issued, use PKCE instead.",
  client_secret: "Optional. If left empty, a secret is auto-generated. Only shown once after creation.",
  redirect_uris: "Allowed callback URLs. The redirect_uri in each authorization request must exactly match one of these. No wildcards, max 10.",
  post_logout_redirect_uris: "Allowed URLs for OIDC RP-initiated logout. The post_logout_redirect_uri in a logout request must exactly match one of these. Optional — leave empty to disable RP-initiated logout redirects.",
  grant_types: "OAuth2 flows this client is permitted to use.",
  response_types: "What the authorization endpoint returns. Use [code] for the standard Authorization Code flow.",
  scopes: "Scopes the client is allowed to request. Standard: openid, profile, email, address, phone, offline_access.",
  token_endpoint_auth_method: "Public clients use None with PKCE. Confidential clients use Client Secret Basic or Client Secret Post.",
}, "https://getautentico.dev/clients/registering");

// Tips for account dashboard listing fields — links to registering.mdx
export const appTip = makeTip({
  show_in_account: "List this client in the Applications section of the user account dashboard. Off by default.",
  client_uri: "Home page of the application. Used as the Open link on the account dashboard. Must be https (http allowed for localhost).",
  logo_uri: "Use a full URL. HTTP logos load only on loopback with the same scheme, host and port as the Account UI. For HTTPS logos outside the Autentico and theme logo origins, see Allow External HTTPS Images in Settings → Security.",
  description: "Short description shown under the application name on the account dashboard.",
}, "https://getautentico.dev/clients/registering");

// Tips for per-client override fields — links to per-client-overrides.mdx
export const overrideTip = makeTip({
  access_token_expiration: "Override the access token lifetime for this client. Leave empty to use the global default.",
  refresh_token_expiration: "Override the refresh token lifetime for this client. Leave empty to use the global default.",
  authorization_code_expiration: "Override the authorization code TTL for this client. Leave empty to use the global default.",
  allowed_audiences: "Additional aud values added to access tokens issued to this client.",
  allow_self_signup: "Override the global allow_self_signup setting for this client's login page.",
  sso_session_idle_timeout: "Override the IdP session idle timeout for sessions from this client. Leave empty to use the global default.",
  trust_device_enabled: "Enable or disable trusted devices for users authenticating through this client.",
  trust_device_expiration: "Override the trusted device token lifetime for this client.",
}, "https://getautentico.dev/configuration/per-client-overrides");

// Tips for back-channel logout fields — links to registering.mdx
export const logoutTip = makeTip({
  backchannel_logout_uri: "URL that receives a signed Logout Token when a user's session ends. Must be absolute, without a fragment. Public clients must use https; confidential clients may use http. Leave empty to disable.",
  backchannel_logout_session_required: "Always include sid in Logout Tokens. Logouts that would carry only sub, such as revoking all of a user's password-grant sessions, are not sent to this client.",
}, "https://getautentico.dev/clients/registering");

export const accessTip = {
  restrict_access: "Limit sign-in to this client to the users and groups listed below. Applies to every sign-in path, including SSO, token refresh and device codes.",
  allowed_groups: "Members of any of these groups can sign in when Restrict Access is on.",
  allowed_users: "These users can sign in when Restrict Access is on, regardless of group membership.",
};
