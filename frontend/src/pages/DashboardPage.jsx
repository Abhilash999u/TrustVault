import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  FileText,
  HardDrive,
  Share2,
  ShieldCheck,
  UploadCloud,
} from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import {
  formatBytes,
  formatDate,
  getAccessBadgeClasses,
  getFileTypeLabel,
} from "../utils/format";

export default function DashboardPage() {
  const { user } = useAuth();
  const [ownedData, setOwnedData] = useState({ items: [], total: 0 });
  const [sharedData, setSharedData] = useState({ items: [], total: 0 });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;
    async function loadSummary() {
      setLoading(true);
      setError("");
      try {
        const [owned, shared] = await Promise.all([
          apiRequest("/documents?page=1&page_size=5"),
          apiRequest("/documents/shared?page=1&page_size=5"),
        ]);
        if (active) {
          setOwnedData(owned);
          setSharedData(shared);
        }
      } catch (err) {
        if (active) {
          setError(err.message || "Failed to load dashboard summary.");
        }
      } finally {
        if (active) {
          setLoading(false);
        }
      }
    }
    loadSummary();
    return () => {
      active = false;
    };
  }, []);

  const recentOwnedSize = ownedData.items.reduce(
    (sum, doc) => sum + (doc.file_size || 0),
    0
  );

  return (
    <div className="space-y-8">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            Welcome back, {user?.username}
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Overview of your private document vault and shared collaborations.
          </p>
        </div>

        <Link
          to="/upload"
          className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-xs transition-colors hover:bg-indigo-700 self-start"
        >
          <UploadCloud className="h-4 w-4" />
          Upload document
        </Link>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">
          {error}
        </div>
      )}

      {/* Stat cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">
              My Documents
            </span>
            <FileText className="h-5 w-5 text-indigo-600" />
          </div>
          <p className="mt-2 text-3xl font-bold text-slate-900">
            {loading ? "—" : ownedData.total}
          </p>
          <Link
            to="/documents"
            className="mt-2 inline-block text-xs font-semibold text-indigo-600 hover:text-indigo-700"
          >
            Manage owned files →
          </Link>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">
              Shared With Me
            </span>
            <Share2 className="h-5 w-5 text-emerald-600" />
          </div>
          <p className="mt-2 text-3xl font-bold text-slate-900">
            {loading ? "—" : sharedData.total}
          </p>
          <Link
            to="/shared"
            className="mt-2 inline-block text-xs font-semibold text-emerald-600 hover:text-emerald-700"
          >
            Open shared workspace →
          </Link>
        </div>

        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs sm:col-span-2 lg:col-span-1">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-slate-500">
              Recent Files Volume
            </span>
            <HardDrive className="h-5 w-5 text-slate-600" />
          </div>
          <p className="mt-2 text-3xl font-bold text-slate-900">
            {loading ? "—" : formatBytes(recentOwnedSize)}
          </p>
          <div className="mt-2 flex items-center gap-1.5 text-xs text-slate-500">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-600" />
            Stored outside public directories
          </div>
        </div>
      </div>

      {/* Recent lists */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">
              Recent My Documents
            </h2>
            <Link
              to="/documents"
              className="text-xs font-semibold text-indigo-600 hover:text-indigo-700"
            >
              View all
            </Link>
          </div>

          {loading ? (
            <p className="py-8 text-center text-sm text-slate-500">Loading...</p>
          ) : ownedData.items.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500">
              No uploaded documents yet.
            </p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {ownedData.items.map((doc) => (
                <li
                  key={doc.id}
                  className="flex items-center justify-between gap-3 py-3"
                >
                  <div className="min-w-0">
                    <Link
                      to={`/documents/${doc.id}`}
                      className="block truncate text-sm font-medium text-slate-900 hover:text-indigo-600"
                    >
                      {doc.original_filename}
                    </Link>
                    <p className="text-xs text-slate-500">
                      {formatBytes(doc.file_size)} • {formatDate(doc.created_at)}
                    </p>
                  </div>
                  <span className="shrink-0 rounded-md bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-700">
                    {getFileTypeLabel(doc.content_type)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="rounded-xl border border-slate-200 bg-white p-5 shadow-2xs">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-900">
              Recently Shared With Me
            </h2>
            <Link
              to="/shared"
              className="text-xs font-semibold text-indigo-600 hover:text-indigo-700"
            >
              View all
            </Link>
          </div>

          {loading ? (
            <p className="py-8 text-center text-sm text-slate-500">Loading...</p>
          ) : sharedData.items.length === 0 ? (
            <p className="py-8 text-center text-sm text-slate-500">
              No documents have been shared with you yet.
            </p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {sharedData.items.map((doc) => (
                <li
                  key={doc.id}
                  className="flex items-center justify-between gap-3 py-3"
                >
                  <div className="min-w-0">
                    <Link
                      to={`/documents/${doc.id}`}
                      className="block truncate text-sm font-medium text-slate-900 hover:text-indigo-600"
                    >
                      {doc.original_filename}
                    </Link>
                    <p className="text-xs text-slate-500">
                      From {doc.owner_username} • {formatBytes(doc.file_size)}
                    </p>
                  </div>
                  <span
                    className={`shrink-0 rounded-full px-2.5 py-0.5 text-xs font-semibold capitalize ${getAccessBadgeClasses(
                      doc.access_level
                    )}`}
                  >
                    {doc.access_level}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
