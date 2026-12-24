import { createContext, useContext, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type User } from "./api";

interface AuthState {
  user: User | null;
  needsSetup: boolean;
  loading: boolean;
  error: unknown;
  setUser: (u: User | null) => void;
  logout: () => Promise<void>;
}

interface SetupStatus {
  needsSetup: boolean;
}

const AuthContext = createContext<AuthState | null>(null);

export const meKey = ["auth", "me"] as const;
export const setupKey = ["setup", "status"] as const;

const RETURN_KEY = "ca-manager-return-to-ssh";

/** Signs in again with the identity provider and returns to “My SSH access”. */
export function signInAgain(idpId: string) {
  sessionStorage.setItem(RETURN_KEY, "1");
  window.location.assign(`/api/auth/idp/${encodeURIComponent(idpId)}/start`);
}

// The redirect back always lands on the start page.
if (sessionStorage.getItem(RETURN_KEY)) {
  sessionStorage.removeItem(RETURN_KEY);
  if (window.location.pathname === "/") window.history.replaceState(null, "", "/ssh");
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();

  const setup = useQuery({
    queryKey: setupKey,
    queryFn: () => api.get<SetupStatus>("/setup/status"),
    staleTime: Infinity,
  });

  const me = useQuery({
    queryKey: meKey,
    enabled: setup.data?.needsSetup === false,
    queryFn: async () => {
      try {
        const res = await api.get<{ user: User }>("/auth/me");
        return res.user;
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) return null;
        throw e;
      }
    },
    staleTime: 60_000,
    retry: false,
  });

  const setupDone: SetupStatus = { needsSetup: false };

  const logoutMut = useMutation({
    mutationFn: () => api.post<void>("/auth/logout"),
    onSettled: () => {
      qc.clear();
      qc.setQueryData(setupKey, setupDone);
      qc.setQueryData(meKey, null);
    },
  });

  const value: AuthState = {
    user: me.data ?? null,
    needsSetup: setup.data?.needsSetup ?? false,
    loading: setup.isPending || (setup.data?.needsSetup === false && me.isPending),
    error: setup.error ?? me.error,
    setUser: (u) => {
      qc.setQueryData(setupKey, setupDone);
      qc.setQueryData(meKey, u);
    },
    logout: async () => {
      await logoutMut.mutateAsync().catch(() => undefined);
    },
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth outside of AuthProvider");
  return ctx;
}
