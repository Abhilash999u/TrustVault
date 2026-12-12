import { KeyRound, Mail, ShieldCheck, User } from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { formatDate } from "../utils/format";

export default function ProfilePage() {
  const { user } = useAuth();

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          Profile &amp; Security
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Your verified TrustVault account details and active session protections.
        </p>
      </div>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-2xs">
        <div className="flex items-center gap-4 border-b border-slate-100 pb-5">
          <div className="flex h-14 w-14 items-center justify-center rounded-2xl bg-indigo-50 text-indigo-600">
            <User className="h-7 w-7" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-slate-900">{user?.username}</h2>
            <p className="text-sm text-slate-500">{user?.email}</p>
          </div>
        </div>

        <dl className="mt-5 grid gap-4 text-sm sm:grid-cols-2">
          <div className="rounded-xl bg-slate-50 p-4">
            <dt className="flex items-center gap-1.5 text-xs font-medium text-slate-500">
              <User className="h-3.5 w-3.5" />
              User ID
            </dt>
            <dd className="mt-1 break-all font-mono text-xs text-slate-800">
              {user?.id}
            </dd>
          </div>

          <div className="rounded-xl bg-slate-50 p-4">
            <dt className="flex items-center gap-1.5 text-xs font-medium text-slate-500">
              <Mail className="h-3.5 w-3.5" />
              Account Status
            </dt>
            <dd className="mt-1">
              <span className="inline-flex rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-700 ring-1 ring-emerald-200">
                {user?.is_active ? "Active" : "Inactive"}
              </span>
            </dd>
          </div>

          <div className="rounded-xl bg-slate-50 p-4 sm:col-span-2">
            <dt className="text-xs font-medium text-slate-500">Member Since</dt>
            <dd className="mt-1 font-medium text-slate-900">
              {formatDate(user?.created_at)}
            </dd>
          </div>
        </dl>
      </section>

      <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-2xs">
        <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
          <ShieldCheck className="h-5 w-5 text-emerald-600" />
          Active Security Controls
        </h2>
        <ul className="mt-4 space-y-2.5 text-sm text-slate-600">
          <li className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 shrink-0 text-indigo-600" />
            Passwords hashed server-side with Argon2id.
          </li>
          <li className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 shrink-0 text-indigo-600" />
            Short-lived 15-minute HS256 JWT access tokens held in memory only.
          </li>
          <li className="flex items-center gap-2">
            <KeyRound className="h-4 w-4 shrink-0 text-indigo-600" />
            Rotating refresh tokens stored as SHA-256 hashes in PostgreSQL and delivered via HttpOnly cookies with double-submit CSRF protection.
          </li>
        </ul>
      </section>
    </div>
  );
}
