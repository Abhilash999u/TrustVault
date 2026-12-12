import { useState } from "react";
import { Link } from "react-router-dom";
import {
  ChevronLeft,
  ChevronRight,
  Download,
  ExternalLink,
  FileText,
  LayoutGrid,
  List,
  Search,
  Trash2,
} from "lucide-react";
import { downloadDocumentBlob } from "../api/client";
import {
  formatBytes,
  formatDate,
  getAccessBadgeClasses,
  getFileTypeLabel,
} from "../utils/format";

const FILE_TYPE_OPTIONS = [
  { value: "", label: "All types" },
  { value: "application/pdf", label: "PDF" },
  { value: "image/", label: "Images" },
  { value: "text/", label: "Text / CSV / Markdown" },
  { value: "application/json", label: "JSON" },
  {
    value:
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    label: "Word (DOCX)",
  },
  {
    value: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    label: "Excel (XLSX)",
  },
];

export default function DocumentListView({
  title,
  subtitle,
  documents,
  total,
  page,
  totalPages,
  loading,
  error,
  search,
  contentType,
  onSearchChange,
  onContentTypeChange,
  onPageChange,
  onDelete,
  emptyTitle,
  emptyDescription,
  emptyAction,
  showOwnerColumn = false,
}) {
  const [viewMode, setViewMode] = useState("table");
  const [downloadingId, setDownloadingId] = useState(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState(null);
  const [deletingId, setDeletingId] = useState(null);
  const [actionError, setActionError] = useState("");

  const handleDownload = async (doc) => {
    setActionError("");
    setDownloadingId(doc.id);
    try {
      await downloadDocumentBlob(doc.id, doc.original_filename);
    } catch (err) {
      setActionError(err.message || "Failed to download document.");
    } finally {
      setDownloadingId(null);
    }
  };

  const handleConfirmDelete = async (docId) => {
    if (!onDelete) return;
    setActionError("");
    setDeletingId(docId);
    try {
      await onDelete(docId);
      setConfirmDeleteId(null);
    } catch (err) {
      setActionError(err.message || "Failed to delete document.");
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-900">
            {title}
          </h1>
          <p className="mt-1 text-sm text-slate-600">{subtitle}</p>
        </div>

        <div className="inline-flex items-center rounded-lg border border-slate-200 bg-white p-1 shadow-2xs self-start">
          <button
            type="button"
            onClick={() => setViewMode("table")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              viewMode === "table"
                ? "bg-indigo-600 text-white"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            <List className="h-3.5 w-3.5" />
            Table
          </button>
          <button
            type="button"
            onClick={() => setViewMode("cards")}
            className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
              viewMode === "cards"
                ? "bg-indigo-600 text-white"
                : "text-slate-600 hover:text-slate-900"
            }`}
          >
            <LayoutGrid className="h-3.5 w-3.5" />
            Cards
          </button>
        </div>
      </div>

      {/* Search & filter toolbar */}
      <div className="flex flex-col gap-3 rounded-xl border border-slate-200 bg-white p-4 shadow-2xs sm:flex-row sm:items-center">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-slate-400" />
          <input
            type="search"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Search by filename..."
            className="w-full rounded-lg border border-slate-300 bg-white py-2 pr-3 pl-9 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none"
          />
        </div>
        <select
          value={contentType}
          onChange={(e) => onContentTypeChange(e.target.value)}
          aria-label="Filter by file type"
          className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none sm:w-52"
        >
          {FILE_TYPE_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {(error || actionError) && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">
          {error || actionError}
        </div>
      )}

      {loading ? (
        <div className="flex items-center justify-center rounded-xl border border-slate-200 bg-white py-16">
          <div className="flex items-center gap-3 text-sm text-slate-500">
            <div className="h-5 w-5 animate-spin rounded-full border-2 border-indigo-200 border-t-indigo-600" />
            Loading documents...
          </div>
        </div>
      ) : documents.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-300 bg-white px-6 py-14 text-center">
          <FileText className="mx-auto h-10 w-10 text-slate-300" />
          <h3 className="mt-3 text-base font-semibold text-slate-900">
            {emptyTitle}
          </h3>
          <p className="mt-1 text-sm text-slate-500">{emptyDescription}</p>
          {emptyAction && <div className="mt-5">{emptyAction}</div>}
        </div>
      ) : viewMode === "table" ? (
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xs">
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-slate-200 text-left text-sm">
              <thead className="bg-slate-50 text-xs font-semibold tracking-wider text-slate-500 uppercase">
                <tr>
                  <th className="px-4 py-3">Document</th>
                  <th className="px-4 py-3">Type</th>
                  <th className="px-4 py-3">Size</th>
                  {showOwnerColumn && <th className="px-4 py-3">Owner</th>}
                  <th className="px-4 py-3">Access</th>
                  <th className="px-4 py-3">Uploaded</th>
                  <th className="px-4 py-3 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {documents.map((doc) => (
                  <tr key={doc.id} className="hover:bg-slate-50/80">
                    <td className="px-4 py-3.5 font-medium text-slate-900">
                      <Link
                        to={`/documents/${doc.id}`}
                        className="hover:text-indigo-600 hover:underline"
                      >
                        {doc.original_filename}
                      </Link>
                    </td>
                    <td className="px-4 py-3.5">
                      <span className="rounded-md bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-700">
                        {getFileTypeLabel(doc.content_type)}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-slate-600">
                      {formatBytes(doc.file_size)}
                    </td>
                    {showOwnerColumn && (
                      <td className="px-4 py-3.5 text-slate-600">
                        {doc.owner_username}
                      </td>
                    )}
                    <td className="px-4 py-3.5">
                      <span
                        className={`inline-flex rounded-full px-2.5 py-0.5 text-xs font-semibold capitalize ${getAccessBadgeClasses(
                          doc.access_level
                        )}`}
                      >
                        {doc.access_level}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-slate-500">
                      {formatDate(doc.created_at)}
                    </td>
                    <td className="px-4 py-3.5 text-right">
                      <div className="inline-flex items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => handleDownload(doc)}
                          disabled={downloadingId === doc.id}
                          className="rounded-lg border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100 hover:text-slate-900 disabled:opacity-50"
                          title="Download"
                        >
                          <Download className="h-4 w-4" />
                        </button>
                        <Link
                          to={`/documents/${doc.id}`}
                          className="rounded-lg border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100 hover:text-indigo-600"
                          title="Details"
                        >
                          <ExternalLink className="h-4 w-4" />
                        </Link>
                        {onDelete && doc.access_level === "owner" && (
                          confirmDeleteId === doc.id ? (
                            <div className="inline-flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() => handleConfirmDelete(doc.id)}
                                disabled={deletingId === doc.id}
                                className="rounded-md bg-rose-600 px-2 py-1 text-xs font-medium text-white hover:bg-rose-700 disabled:opacity-50"
                              >
                                {deletingId === doc.id ? "..." : "Confirm"}
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(null)}
                                className="rounded-md border border-slate-200 px-2 py-1 text-xs text-slate-600 hover:bg-slate-100"
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(doc.id)}
                              className="rounded-lg border border-slate-200 p-1.5 text-rose-600 hover:bg-rose-50"
                              title="Delete"
                            >
                              <Trash2 className="h-4 w-4" />
                            </button>
                          )
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {documents.map((doc) => (
            <div
              key={doc.id}
              className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-5 shadow-2xs transition-shadow hover:shadow-md"
            >
              <div>
                <div className="flex items-start justify-between gap-2">
                  <span className="rounded-md bg-indigo-50 px-2.5 py-1 text-xs font-bold text-indigo-700">
                    {getFileTypeLabel(doc.content_type)}
                  </span>
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-semibold capitalize ${getAccessBadgeClasses(
                      doc.access_level
                    )}`}
                  >
                    {doc.access_level}
                  </span>
                </div>
                <Link
                  to={`/documents/${doc.id}`}
                  className="mt-3 block truncate text-base font-semibold text-slate-900 hover:text-indigo-600"
                  title={doc.original_filename}
                >
                  {doc.original_filename}
                </Link>
                <div className="mt-2 space-y-1 text-xs text-slate-500">
                  <p>Size: {formatBytes(doc.file_size)}</p>
                  {showOwnerColumn && <p>Owner: {doc.owner_username}</p>}
                  <p>Uploaded: {formatDate(doc.created_at)}</p>
                </div>
              </div>

              <div className="mt-5 flex items-center justify-between border-t border-slate-100 pt-3">
                <Link
                  to={`/documents/${doc.id}`}
                  className="text-xs font-semibold text-indigo-600 hover:text-indigo-700"
                >
                  View details →
                </Link>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleDownload(doc)}
                    disabled={downloadingId === doc.id}
                    className="rounded-lg border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100 disabled:opacity-50"
                    title="Download"
                  >
                    <Download className="h-4 w-4" />
                  </button>
                  {onDelete && doc.access_level === "owner" && (
                    confirmDeleteId === doc.id ? (
                      <button
                        type="button"
                        onClick={() => handleConfirmDelete(doc.id)}
                        disabled={deletingId === doc.id}
                        className="rounded-md bg-rose-600 px-2 py-1 text-xs font-medium text-white hover:bg-rose-700"
                      >
                        Confirm
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={() => setConfirmDeleteId(doc.id)}
                        className="rounded-lg border border-slate-200 p-1.5 text-rose-600 hover:bg-rose-50"
                        title="Delete"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    )
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Pagination */}
      {total > 0 && (
        <div className="flex items-center justify-between rounded-xl border border-slate-200 bg-white px-4 py-3 text-sm text-slate-600">
          <span>
            Showing page <strong className="text-slate-900">{page}</strong> of{" "}
            <strong className="text-slate-900">{totalPages}</strong> ({total}{" "}
            {total === 1 ? "document" : "documents"})
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => onPageChange(page - 1)}
              className="inline-flex items-center gap-1 rounded-lg border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Prev
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => onPageChange(page + 1)}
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
