import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { ArrowLeft, ShieldCheck } from "lucide-react";
import { apiRequest } from "../api/client";
import { PasswordField, PasswordStrengthMeter } from "../components/PasswordField";
import { evaluatePasswordPolicy, MIN_PASSWORD_LENGTH } from "../utils/passwordPolicy";

export default function ResetPasswordPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const token = searchParams.get("token") || "";

  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError("");

    if (!token.trim()) {
      setError("Password reset token is missing or invalid.");
      return;
    }

    const policy = evaluatePasswordPolicy(newPassword);
    if (!policy.valid) {
      setError(policy.errors[0]);
      return;
    }

    if (newPassword !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      const data = await apiRequest("/auth/reset-password", {
        method: "POST",
        body: {
          token: token.trim(),
          new_password: newPassword,
          confirm_password: confirmPassword,
        },
        skipAuth: true,
      });
      navigate("/login", {
        replace: true,
        state: {
          notice:
            data?.message ||
            "Your password has been reset successfully. Please sign in with your new password.",
        },
      });
    } catch (err) {
      setError(err.message || "Unable to reset password.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-50 px-4 py-12">
      <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
        <div className="mb-6 text-center">
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-indigo-600 text-white shadow-sm">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Set a new password
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Choose a strong password to regain access to your TrustVault account
          </p>
        </div>

        {!token && (
          <div className="mb-4 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-800">
            This password reset link is incomplete. Please request a new reset email.
          </div>
        )}

        {error && (
          <div className="mb-4 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <PasswordField
              id="reset-new-password"
              label="New password"
              minLength={MIN_PASSWORD_LENGTH}
              autoComplete="new-password"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              placeholder={`Minimum ${MIN_PASSWORD_LENGTH} characters`}
              disabled={!token || submitting}
            />
            <PasswordStrengthMeter password={newPassword} />
          </div>

          <div>
            <PasswordField
              id="reset-confirm-password"
              label="Confirm new password"
              minLength={MIN_PASSWORD_LENGTH}
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              placeholder="Repeat new password"
              disabled={!token || submitting}
              disableClipboard
            />
            {confirmPassword.length > 0 && (
              <p
                className={`mt-1.5 text-xs font-medium ${
                  newPassword === confirmPassword ? "text-emerald-700" : "text-rose-600"
                }`}
              >
                {newPassword === confirmPassword
                  ? "Passwords match."
                  : "Passwords do not match."}
              </p>
            )}
          </div>

          <button
            type="submit"
            disabled={!token || submitting}
            className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-xs transition-colors hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {submitting ? "Updating password..." : "Reset password"}
          </button>
        </form>

        <p className="mt-6 text-center text-sm text-slate-600">
          <Link
            to="/login"
            className="inline-flex items-center gap-1.5 font-semibold text-indigo-600 hover:text-indigo-700"
          >
            <ArrowLeft className="h-4 w-4" />
            Back to sign in
          </Link>
        </p>
      </div>
    </div>
  );
}
