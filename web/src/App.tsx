import type { ReactNode } from "react";
import { BrowserRouter, Link, Navigate, Route, Routes } from "react-router";
import { errorMessage } from "./api";
import { useAuth } from "./auth";
import Layout from "./components/Layout";
import { Alert, Button, EmptyState, Spinner } from "./components/ui";
import AccountPage from "./pages/AccountPage";
import AuditPage from "./pages/AuditPage";
import CADetailPage from "./pages/CADetailPage";
import CAsPage from "./pages/CAsPage";
import CreateCAPage from "./pages/CreateCAPage";
import { LoginPage, SetupPage } from "./pages/AuthPages";
import DashboardPage from "./pages/DashboardPage";
import MySSHPage from "./pages/MySSHPage";
import NodesPage from "./pages/NodesPage";
import UsersPage from "./pages/UsersPage";
import { IdpEditPage, IdpsPage } from "./pages/IdpPages";

function FullScreen({ children }: { children: ReactNode }) {
  return <div className="flex min-h-dvh items-center justify-center p-6 text-fg-subtle">{children}</div>;
}

function AdminOnly({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  if (user?.role !== "admin") return <Navigate to="/" replace />;
  return children;
}

/** Administrators and viewers; the “User” role only has SSH access. */
function StaffOnly({ children }: { children: ReactNode }) {
  const { user } = useAuth();
  if (user?.role === "user") return <Navigate to="/ssh" replace />;
  return children;
}

function NotFound() {
  return (
    <EmptyState title="Page not found">
      <Link to="/" className="font-medium text-fg underline decoration-line-strong underline-offset-4 hover:decoration-fg">
        Back to overview
      </Link>
    </EmptyState>
  );
}

export default function App() {
  const { loading, needsSetup, user, error } = useAuth();

  if (loading) {
    return (
      <FullScreen>
        <Spinner />
      </FullScreen>
    );
  }
  if (error) {
    return (
      <FullScreen>
        <div className="w-full max-w-sm space-y-4">
          <Alert>{errorMessage(error)}</Alert>
          <Button variant="secondary" onClick={() => window.location.reload()}>
            Reload
          </Button>
        </div>
      </FullScreen>
    );
  }
  if (needsSetup) return <SetupPage />;
  if (!user) return <LoginPage />;

  return (
    <BrowserRouter>
      <Routes>
        <Route element={<Layout />}>
          <Route
            index
            element={
              <StaffOnly>
                <DashboardPage />
              </StaffOnly>
            }
          />
          <Route path="ssh" element={<MySSHPage />} />
          <Route
            path="cas"
            element={
              <StaffOnly>
                <CAsPage />
              </StaffOnly>
            }
          />
          <Route
            path="cas/new"
            element={
              <AdminOnly>
                <CreateCAPage />
              </AdminOnly>
            }
          />
          <Route
            path="cas/:id"
            element={
              <StaffOnly>
                <CADetailPage />
              </StaffOnly>
            }
          />
          <Route
            path="nodes"
            element={
              <AdminOnly>
                <NodesPage />
              </AdminOnly>
            }
          />
          <Route
            path="users"
            element={
              <AdminOnly>
                <UsersPage />
              </AdminOnly>
            }
          />
          <Route
            path="audit"
            element={
              <AdminOnly>
                <AuditPage />
              </AdminOnly>
            }
          />
          <Route
            path="idps"
            element={
              <AdminOnly>
                <IdpsPage />
              </AdminOnly>
            }
          />
          <Route
            path="idps/:id"
            element={
              <AdminOnly>
                <IdpEditPage />
              </AdminOnly>
            }
          />
          <Route path="login" element={<Navigate to="/" replace />} />
          <Route path="account" element={<AccountPage />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
