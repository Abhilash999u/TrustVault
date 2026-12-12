import { useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

export default function LogoutPage() {
  const { logout } = useAuth();
  const navigate = useNavigate();

  useEffect(() => {
    let active = true;
    async function performLogout() {
      await logout();
      if (active) {
        navigate("/login", {
          replace: true,
          state: { notice: "You have been securely logged out." },
        });
      }
    }
    performLogout();
    return () => {
      active = false;
    };
  }, [logout, navigate]);

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-50">
      <div className="flex flex-col items-center gap-3">
        <div className="h-8 w-8 animate-spin rounded-full border-4 border-indigo-200 border-t-indigo-600" />
        <p className="text-sm font-medium text-slate-600">
          Revoking session and logging out...
        </p>
      </div>
    </div>
  );
}
