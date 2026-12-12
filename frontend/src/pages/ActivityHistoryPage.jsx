import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  ChevronLeft,
  ChevronRight,
  History,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { apiRequest } from "../api/client";
import { formatBytes, formatDate } from "../utils/format";

const ACTION_OPTIONS = [
  { value: "", label: "All actions" },
  { value: "login_success", label: "Login (Success)" },
  { value: "login_failed", label: "Login (Failed)" },
  { value: "login_rate_limited", label: "Login Rate Limited" },
  { value: "register_rate_limited", label: "Registration Rate Limited" },
  { value: "logout", label: "Logout" },
  { value: "password_reset_requested", label: "Password Reset Requested" },
  { value: "password_reset_completed", label: "Password Reset Completed" },
  { value: "password_reset_failed", label: "Password Reset Failed" },
  { value: "password_reset_rate_limited", label: "Password Reset Rate Limited" },
  { value: "jwt_auth_failed", label: "JWT Auth Failed" },
  { value: "csrf_validation_failed", label: "CSRF Validation Failed" },
  { value: "refresh_failed", label: "Token Refresh Failed" },
  { value: "refresh_token_reuse_detected", label: "Token Reuse Detected" },
  { value: "document_upload", label: "Document Upload" },
  { value: "document_access", label: "Document Access" },
  { value: "document_download", label: "Document Download" },
  { value: "document_rename", label: "Document Rename" },
  { value: "document_replace", label: "Document Replace" },
  { value: "document_delete", label: "Document Delete" },
  { value: "document_share", label: "Document Share" },
  { value: "permission_update", label: "Permission Update" },
  { value: "permission_revoke", label: "Permission Revoke" },
];

const ACTION_LABELS = Object.fromEntries(
  ACTION_OPTIONS.filter((opt) => opt.value).map((opt) => [opt.value, opt.label])
);

function formatDetails(details) {
  if (!details || Object.keys(details).length === 0) return "—";
  if (details.old_filename && details.new_filename) {
    return `${details.old_filename} → ${details.new_filename}`;
  }
  if (details.target_username && details.old_permission && details.new_permission) {
    return `${details.target_username}: ${details.old_permission} → ${details.new_permission}`;
  }
  if (details.target_username && details.permission) {
    return `Shared with ${details.target_username} (${details.permission})`;
  }
  if (details.target_username) {
    return `User: ${details.target_username}`;
  }
  if (details.reason) {
    return details.reason.replaceAll("_", " ");
  }
  if (typeof details.file_size === "number") {
    return `Size: ${formatBytes(details.file_size)}`;
  }
  if (details.method) {
    return details.method.replaceAll("_", " ");
  }
  return "—";
}

export default function ActivityHistoryPage() {
  const [data, setData] = useState({
    items: [],
    total: 0,
    page: 1,
    total_pages: 1,
  });
  const [page, setPage] = useState(1);
  const [actionFilter, setActionFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: "12",
      });
      if (actionFilter) params.set("action", actionFilter);
      if (statusFilter) params.set("status", statusFilter);

      const response = await apiRequest(`/audit-logs?${params.toString()}`);
      setData(response);
    } catch (err) {
      setError(err.message || "Failed to load activity history.");
    } finally {
      setLoading(false);
    }
  }, [page, actionFilter, statusFilter]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          Activity History
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Append-only security audit trail for your account and owned documents.
        </p>
      </div>

      {/* Filters */}
      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-2xs sm:flex-row sm:items-center">
        <select
          value={actionFilter}
          onChange={(e) => {
            setActionFilter(e.target.value);
            setPage(1);
          }}
          aria-label="Filter by action"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none sm:w-64"
        >
          {ACTION_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          value={statusFilter}
          onChange={(e) => {
            setStatusFilter(e.target.value);
            setPage(1);
          }}
          aria-label="Filter by status"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none sm:w-44"
        >
          <option value="">All statuses</option>
          <option value="success">Success</option>
          <option value="failure">Failure</option>
        </select>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">
          {error}
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center rounded-xl border border-slate-200 bg-white py-16">
          <div className="flex items-center gap-3 text-sm text-slate-500">
            <div className="h-5 w-5 animate-spin rounded-full border-2 border-indigo-200 border-t-indigo-600" />
            Loading activity history...
          </div>
        </div>
      ) : data.items.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-14 text-center">
          <History className="mx-auto h-10 w-10 text-slate-300" />
          <h3 className="mt-3 text-base font-semibold text-slate-900">
            No matching activity found
          </h3>
          <p className="mt-1 text-sm text-slate-500">
            Adjust your action or status filters to view recorded security events.
          </p>
        </div>
      ) : (
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xs">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-semibold tracking-wider text-slate-500 uppercase">
                <tr>
                  <th className="px-4 py-3">Action</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Document</th>
                  <th className="px-4 py-3">Actor</th>
                  <th className="px-4 py-3">Details</th>
                  <th className="px-4 py-3">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {data.items.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50/80">
                    <td className="px-4 py-3.5 font-medium text-slate-900">
                      {ACTION_LABELS[item.action] || item.action}
                    </td>
                    <td className="px-4 py-3.5">
                      {item.status === "success" ? (
                        <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-700 ring-1 ring-emerald-200">
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Success
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded-full bg-rose-50 px-2.5 py-0.5 text-xs font-semibold text-rose-700 ring-1 ring-rose-200">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Failure
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3.5 text-slate-700">
                      {item.document_filename ? (
                        item.document_id ? (
                          <Link
                            to={`/documents/${item.document_id}`}
                            className="font-medium text-indigo-600 hover:underline"
                          >
                            {item.document_filename}
                          </Link>
                        ) : (
                          <span>{item.document_filename}</span>
                        )
                      ) : (
                        <span className="text-slate-400">—</span>
                      )}
                    </td>
                    <td className="px-4 py-3.5 text-slate-600">
                      {item.actor_username || "—"}
                    </td>
                    <td className="px-4 py-3.5 text-xs text-slate-600">
                      {formatDetails(item.details)}
                    </td>
                    <td className="px-4 py-3.5 whitespace-nowrap text-slate-500">
                      {formatDate(item.created_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {data.total > 0 && (
        <div className="flex items-center justify-between rounded-xl border border-slate-200 bg-white px-4 py-3 text-sm text-slate-600">
          <span>
            Showing page <strong className="text-slate-900">{data.page}</strong>{" "}
            of <strong className="text-slate-900">{data.total_pages}</strong> (
            {data.total} {data.total === 1 ? "event" : "events"})
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={data.page <= 1}
              onClick={() => setPage(data.page - 1)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Prev
            </button>
            <button
              type="button"
              disabled={data.page >= data.total_pages}
              onClick={() => setPage(data.page + 1)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
