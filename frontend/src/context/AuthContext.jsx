import { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  apiRequest,
  hasCsrfCookie,
  refreshSession,
  setAccessToken,
  setSessionExpiredHandler,
} from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  const fetchCurrentUser = useCallback(async () => {
    const profile = await apiRequest("/auth/me");
    setUser(profile);
    return profile;
  }, []);

  useEffect(() => {
    setSessionExpiredHandler(() => {
      setAccessToken(null);
      setUser(null);
    });

    let active = true;
    async function restoreSession() {
      try {
        if (hasCsrfCookie()) {
          const refreshed = await refreshSession();
          if (refreshed && active) {
            await fetchCurrentUser();
          }
        }
      } catch {
        if (active) {
          setAccessToken(null);
          setUser(null);
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }

    restoreSession();
    return () => {
      active = false;
      setSessionExpiredHandler(null);
    };
  }, [fetchCurrentUser]);

  const login = useCallback(
    async (email, password) => {
      const data = await apiRequest("/auth/login", {
        method: "POST",
        body: { email, password },
        skipAuth: true,
      });
      setAccessToken(data.access_token);
      return fetchCurrentUser();
    },
    [fetchCurrentUser]
  );

  const register = useCallback(async (username, email, password, confirmPassword) => {
    const body = { username, email, password };
    if (typeof confirmPassword === "string") {
      body.confirm_password = confirmPassword;
    }
    return apiRequest("/auth/register", {
      method: "POST",
      body,
      skipAuth: true,
    });
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiRequest("/auth/logout", {
        method: "POST",
        csrf: true,
        skipAuth: true,
      });
    } catch {
      // Clear client state even if server cookie already expired.
    } finally {
      setAccessToken(null);
      setUser(null);
    }
  }, []);

  const value = {
    user,
    loading,
    isAuthenticated: Boolean(user),
    login,
    register,
    logout,
    refreshUser: fetchCurrentUser,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside an AuthProvider.");
  }
  return ctx;
}
