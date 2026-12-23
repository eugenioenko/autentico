import { lazy, Suspense, useMemo } from "react";
import { BrowserRouter, Routes, Route, Navigate, useNavigate, useLocation, Outlet } from "react-router-dom";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { Alert, Button, Spinner, Stack, Toaster } from "@yarcl/react";
import { AuthProvider, RequireAuth } from "oidc-js-react";
import type { OidcConfig } from "oidc-js-react";
import apiClient from "./api/client";
import AuthBridge from "./components/AuthBridge";
import AdminLayout from "./layouts/AdminLayout";
import "./pages/AuthScreen.css";

function AdminAccess() {
  // Security invariants §Admin API access. A token can outlive the admin role.
  // Check the current account before mounting even pages backed by directory APIs.
  const access = useQuery({
    queryKey: ["admin-access"],
    queryFn: async ({ signal }) => {
      const { data } = await apiClient.get<{ data: { role: string } }>("/account/api/profile", { signal });
      if (!data.data?.role) throw new Error("Missing account role");
      return data.data.role === "admin";
    },
    refetchOnMount: "always",
    gcTime: 0,
  });

  if (!access.isFetchedAfterMount || access.isPending) return <Spinner label="Checking admin access" />;
  // A failed refetch can retain a previous admin result. Keep the page hidden until a check succeeds.
  if (access.isError) {
    return (
      <div className="auth-screen">
        <Stack gap="lg" align="center" className="auth-screen-content">
          <Alert color="danger" title="Couldn’t verify administrator access">
            Check your connection and try again.
          </Alert>
          <Button loading={access.isFetching} onClick={() => void access.refetch()}>Try again</Button>
        </Stack>
      </div>
    );
  }
  if (!access.data) return <Navigate to="/access-denied" replace />;
  return <Outlet />;
}

function ProtectedRoute() {
  const { pathname } = useLocation();
  return <RequireAuth key={pathname}><AdminAccess /></RequireAuth>;
}

const LoginPage = lazy(() => import("./pages/LoginPage"));
const CallbackPage = lazy(() => import("./pages/CallbackPage"));
const AccessDeniedPage = lazy(() => import("./pages/AccessDeniedPage"));
const DashboardPage = lazy(() => import("./pages/DashboardPage"));
const ProtectedAppsPage = lazy(() => import("./pages/ProtectedAppsPage"));
const ClientsPage = lazy(() => import("./pages/ClientsPage"));
const UsersPage = lazy(() => import("./pages/UsersPage"));
const SessionsPage = lazy(() => import("./pages/SessionsPage"));
const SettingsPage = lazy(() => import("./pages/SettingsPage"));
const CorsPage = lazy(() => import("./pages/CorsPage"));
const FederationPage = lazy(() => import("./pages/FederationPage"));
const GroupsPage = lazy(() => import("./pages/GroupsPage"));
const GroupMembersPage = lazy(() => import("./pages/GroupMembersPage"));
const DeviceSessionsPage = lazy(() => import("./pages/DeviceSessionsPage"));
const TokensPage = lazy(() => import("./pages/TokensPage"));
const AuditLogPage = lazy(() => import("./pages/AuditLogPage"));

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: 1 } },
});

const BASENAME = "/admin";

const oidcConfig: OidcConfig = {
  issuer: window.location.origin + "/oauth2",
  clientId: "autentico-admin",
  redirectUri: window.location.origin + BASENAME + "/callback",
  scopes: ["openid", "profile", "email", "offline_access"],
  expiryBuffer: 0,
};

function AuthWrapper({ children }: { children: React.ReactNode }) {
  const navigate = useNavigate();

  const onLogin = useMemo(() => (returnTo: string) => {
    sessionStorage.removeItem("oidc_retry");
    const path = returnTo.startsWith(BASENAME)
      ? returnTo.slice(BASENAME.length) || "/"
      : returnTo;
    navigate(path, { replace: true });
  }, [navigate]);

  const onError = useMemo(() => (err: Error) => {
    const isStateError = err.message?.includes("Missing auth state") || err.message?.includes("State parameter");
    if (isStateError && !sessionStorage.getItem("oidc_retry")) {
      sessionStorage.setItem("oidc_retry", "1");
      window.location.href = BASENAME;
      return;
    }
    sessionStorage.removeItem("oidc_retry");
  }, []);

  return (
    <AuthProvider config={oidcConfig} fetchProfile={false} onLogin={onLogin} onError={onError}>
      <AuthBridge />
      {children}
    </AuthProvider>
  );
}

export default function AppRoot() {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter basename={BASENAME}>
        <AuthWrapper>
          <Routes>
            <Route path="/login" element={<Suspense fallback={null}><LoginPage /></Suspense>} />
            <Route path="/callback" element={<Suspense fallback={null}><CallbackPage /></Suspense>} />
            <Route path="/access-denied" element={<Suspense fallback={null}><AccessDeniedPage /></Suspense>} />
            <Route element={<ProtectedRoute />}>
              <Route element={<AdminLayout />}>
                <Route index element={<DashboardPage />} />
                <Route path="clients" element={<ClientsPage />} />
<Route path="protected-apps" element={<ProtectedAppsPage />} />
                <Route path="users" element={<UsersPage />} />
                <Route path="groups" element={<GroupsPage />} />
                <Route path="groups/:groupId/members" element={<GroupMembersPage />} />
                <Route path="sessions" element={<SessionsPage />} />
                <Route path="sessions/:userId/devices/:sessionId" element={<DeviceSessionsPage />} />
                <Route path="tokens" element={<TokensPage />} />
                <Route path="settings" element={<SettingsPage />} />
                <Route path="cors" element={<CorsPage />} />
                <Route path="federation" element={<FederationPage />} />
                <Route path="audit-log" element={<AuditLogPage />} />
              </Route>
            </Route>
          </Routes>
        </AuthWrapper>
      </BrowserRouter>
      <Toaster placement="bottom-right" />
    </QueryClientProvider>
  );
}
