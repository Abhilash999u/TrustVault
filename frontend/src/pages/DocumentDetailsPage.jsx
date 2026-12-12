import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Download,
  Edit3,
  RefreshCw,
  Share2,
  Trash2,
  UserMinus,
  UserPlus,
} from "lucide-react";
import {
  apiRequest,
  checkDuplicateDocument,
  downloadDocumentBlob,
  uploadWithProgress,
} from "../api/client";
import {
  formatBytes,
  formatDate,
  getAccessBadgeClasses,
  getFileTypeLabel,
} from "../utils/format";

export default function DocumentDetailsPage() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [doc, setDoc] = useState(null);
  const [permissions, setPermissions] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [statusMessage, setStatusMessage] = useState("");

  // Rename state
  const [newName, setNewName] = useState("");
  const [renaming, setRenaming] = useState(false);

  // Replace file content state
  const [replacementFile, setReplacementFile] = useState(null);
  const [replaceProgress, setReplaceProgress] = useState(0);
  const [replacing, setReplacing] = useState(false);
  const [replaceDuplicates, setReplaceDuplicates] = useState(null);

  // Share state
  const [recipient, setRecipient] = useState("");
  const [shareLevel, setShareLevel] = useState("view");
  const [sharing, setSharing] = useState(false);

  // Delete confirmation state
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const [downloading, setDownloading] = useState(false);

  const loadDetails = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const metadata = await apiRequest(`/documents/${id}`);
      setDoc(metadata);
      setNewName(metadata.original_filename);

      if (metadata.access_level === "owner") {
        const permList = await apiRequest(`/documents/${id}/permissions`);
        setPermissions(permList);
      } else {
        setPermissions([]);
      }
    } catch (err) {
      setError(err.message || "Failed to load document details.");
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadDetails();
  }, [loadDetails]);

  useEffect(() => {
    const handleFocusOrVisible = () => {
      if (document.visibilityState === "visible") {
        loadDetails();
      }
    };
    window.addEventListener("focus", loadDetails);
    document.addEventListener("visibilitychange", handleFocusOrVisible);
    return () => {
      window.removeEventListener("focus", loadDetails);
      document.removeEventListener("visibilitychange", handleFocusOrVisible);
    };
  }, [loadDetails]);

  const handleDownload = async () => {
    if (!doc) return;
    setError("");
    setDownloading(true);
    try {
      await downloadDocumentBlob(doc.id, doc.original_filename);
    } catch (err) {
      setError(err.message || "Download failed.");
    } finally {
      setDownloading(false);
    }
  };

  const handleRename = async (event) => {
    event.preventDefault();
    if (!doc) return;
    setError("");
    setStatusMessage("");
    setRenaming(true);
    try {
      const updated = await apiRequest(`/documents/${doc.id}`, {
        method: "PATCH",
        body: { original_filename: newName.trim() },
      });
      setDoc(updated);
      setNewName(updated.original_filename);
      setStatusMessage("Document filename updated.");
    } catch (err) {
      setError(err.message || "Failed to rename document.");
    } finally {
      setRenaming(false);
    }
  };

  const performReplace = async (file, allowDuplicate) => {
    if (!doc || !file) return;
    setError("");
    setStatusMessage("");
    setReplacing(true);
    setReplaceProgress(0);
    try {
      const endpoint = allowDuplicate
        ? `/documents/${doc.id}/content?allow_duplicate=true`
        : `/documents/${doc.id}/content?allow_duplicate=false`;
      const updated = await uploadWithProgress(
        endpoint,
        file,
        setReplaceProgress,
        "PUT"
      );
      setDoc(updated);
      setNewName(updated.original_filename);
      setReplacementFile(null);
      setReplaceDuplicates(null);
      setReplaceProgress(0);
      setStatusMessage("Document file content updated.");
    } catch (err) {
      setError(err.message || "Failed to replace document content.");
    } finally {
      setReplacing(false);
    }
  };

  const handleReplaceContent = async (event) => {
    event.preventDefault();
    if (!doc || !replacementFile) return;
    setError("");
    setStatusMessage("");
    setReplaceDuplicates(null);

    let precheckResult = null;
    if (doc.access_level === "owner" && replacementFile.size > 0) {
      try {
        precheckResult = await checkDuplicateDocument(replacementFile);
      } catch {
        precheckResult = null;
      }
    }

    const otherDuplicates = (precheckResult?.duplicates || []).filter(
      (item) => item.id !== doc.id
    );
    if (otherDuplicates.length > 0) {
      setReplaceDuplicates(otherDuplicates);
      return;
    }

    await performReplace(replacementFile, precheckResult !== null);
  };

  const handleShare = async (event) => {
    event.preventDefault();
    if (!doc) return;
    setError("");
    setStatusMessage("");
    setSharing(true);
    try {
      const created = await apiRequest(`/documents/${doc.id}/permissions`, {
        method: "POST",
        body: { recipient: recipient.trim(), permission: shareLevel },
      });
      setPermissions((prev) => [created, ...prev]);
      setRecipient("");
      setStatusMessage(`Shared with ${created.username} (${created.permission}).`);
    } catch (err) {
      setError(err.message || "Failed to share document.");
    } finally {
      setSharing(false);
    }
  };

  const handleChangePermission = async (userId, nextPermission) => {
    if (!doc) return;
    setError("");
    setStatusMessage("");
    try {
      const updated = await apiRequest(
        `/documents/${doc.id}/permissions/${userId}`,
        {
          method: "PATCH",
          body: { permission: nextPermission },
        }
      );
      setPermissions((prev) =>
        prev.map((item) => (item.user_id === userId ? updated : item))
      );
      setStatusMessage(`Updated ${updated.username}'s access to ${nextPermission}.`);
    } catch (err) {
      setError(err.message || "Failed to update permission.");
    }
  };

  const handleRevoke = async (userId, username) => {
    if (!doc) return;
    setError("");
    setStatusMessage("");
    try {
      await apiRequest(`/documents/${doc.id}/permissions/${userId}`, {
        method: "DELETE",
      });
      setPermissions((prev) => prev.filter((item) => item.user_id !== userId));
      setStatusMessage(`Revoked access for ${username}.`);
    } catch (err) {
      setError(err.message || "Failed to revoke permission.");
    }
  };

  const handleDelete = async () => {
    if (!doc) return;
    setError("");
    setDeleting(true);
    try {
      await apiRequest(`/documents/${doc.id}`, { method: "DELETE" });
      navigate("/documents", { replace: true });
    } catch (err) {
      setError(err.message || "Failed to delete document.");
      setDeleting(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center rounded-xl border border-slate-200 bg-white py-20">
        <div className="flex items-center gap-3 text-sm text-slate-500">
          <div className="h-5 w-5 animate-spin rounded-full border-2 border-indigo-200 border-t-indigo-600" />
          Loading document details...
        </div>
      </div>
    );
  }

  if (!doc) {
    return (
      <div className="space-y-4">
        <Link
          to="/documents"
          className="inline-flex items-center gap-1.5 text-sm font-medium text-indigo-600 hover:text-indigo-700"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to My Documents
        </Link>
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">
          {error || "Document could not be found."}
        </div>
      </div>
    );
  }

  const canEdit = doc.access_level === "owner" || doc.access_level === "edit";
  const isOwner = doc.access_level === "owner";

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <Link
          to={isOwner ? "/documents" : "/shared"}
          className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-slate-900"
        >
          <ArrowLeft className="h-4 w-4" />
          Back to {isOwner ? "My Documents" : "Shared Documents"}
        </Link>

        <button
          type="button"
          onClick={handleDownload}
          disabled={downloading}
          className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white shadow-xs hover:bg-indigo-700 disabled:opacity-60"
        >
          <Download className="h-4 w-4" />
          {downloading ? "Downloading..." : "Download securely"}
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">
          {error}
        </div>
      )}

      {statusMessage && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-700">
          {statusMessage}
        </div>
      )}

      {/* Metadata Card */}
      <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-2xs">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <span className="rounded-md bg-indigo-50 px-2.5 py-0.5 text-xs font-bold text-indigo-700">
                {getFileTypeLabel(doc.content_type)}
              </span>
              <span
                className={`rounded-full px-2.5 py-0.5 text-xs font-semibold capitalize ${getAccessBadgeClasses(
                  doc.access_level
                )}`}
              >
                {doc.access_level} access
              </span>
            </div>
            <h1 className="mt-2 break-all text-xl font-bold text-slate-900">
              {doc.original_filename}
            </h1>
          </div>
        </div>

        <dl className="mt-6 grid gap-4 border-t border-slate-100 pt-5 text-sm sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <dt className="text-xs font-medium text-slate-500">Owner</dt>
            <dd className="mt-1 font-medium text-slate-900">
              {doc.owner_username}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">File Size</dt>
            <dd className="mt-1 font-medium text-slate-900">
              {formatBytes(doc.file_size)}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">MIME Type</dt>
            <dd className="mt-1 break-all font-medium text-slate-900">
              {doc.content_type}
            </dd>
          </div>
          <div>
            <dt className="text-xs font-medium text-slate-500">Uploaded</dt>
            <dd className="mt-1 font-medium text-slate-900">
              {formatDate(doc.created_at)}
            </dd>
          </div>
        </dl>
      </section>

      {/* Edit Actions (Owner or Edit Permission) */}
      {canEdit && (
        <div className="grid gap-6 lg:grid-cols-2">
          <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-2xs">
            <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
              <Edit3 className="h-4 w-4 text-indigo-600" />
              Rename Document
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              File extension must stay consistent with the stored file type.
            </p>
            <form onSubmit={handleRename} className="mt-4 flex gap-2">
              <input
                type="text"
                required
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                className="min-w-0 flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none"
              />
              <button
                type="submit"
                disabled={renaming}
                className="rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {renaming ? "Saving..." : "Rename"}
              </button>
            </form>
          </section>

          <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-2xs">
            <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
              <RefreshCw className="h-4 w-4 text-indigo-600" />
              Replace File Content
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Upload a newer version to overwrite this document privately.
            </p>
            <form onSubmit={handleReplaceContent} className="mt-4 space-y-3">
              <input
                type="file"
                onChange={(e) => {
                  setReplacementFile(e.target.files?.[0] || null);
                  setReplaceDuplicates(null);
                }}
                className="block w-full text-xs text-slate-600 file:mr-3 file:rounded-lg file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-slate-700 hover:file:bg-slate-50"
              />
              {replaceDuplicates && (
                <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900">
                  <p className="font-semibold">
                    Identical content already exists in:{" "}
                    {replaceDuplicates.map((d) => d.original_filename).join(", ")}
                  </p>
                  <div className="mt-2 flex flex-wrap gap-2">
                    <button
                      type="button"
                      onClick={() => {
                        setReplacementFile(null);
                        setReplaceDuplicates(null);
                      }}
                      className="rounded border border-slate-300 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50"
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      disabled={replacing}
                      onClick={() => performReplace(replacementFile, true)}
                      className="rounded bg-amber-600 px-2.5 py-1 font-semibold text-white hover:bg-amber-700 disabled:opacity-50"
                    >
                      Replace anyway
                    </button>
                  </div>
                </div>
              )}
              {replacing && (
                <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100">
                  <div
                    className="h-full bg-indigo-600 transition-all"
                    style={{ width: `${replaceProgress}%` }}
                  />
                </div>
              )}
              <button
                type="submit"
                disabled={!replacementFile || replacing}
                className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
              >
                {replacing ? `Uploading (${replaceProgress}%)...` : "Upload new version"}
              </button>
            </form>
          </section>
        </div>
      )}

      {/* Owner-only Sharing & Permissions */}
      {isOwner && (
        <section className="rounded-2xl border border-slate-200 bg-white p-6 shadow-2xs space-y-5">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold text-slate-900">
              <Share2 className="h-4 w-4 text-indigo-600" />
              Share &amp; Manage Permissions
            </h2>
            <p className="mt-1 text-xs text-slate-500">
              Grant view or edit access to another registered TrustVault user by
              email or username.
            </p>
          </div>

          <form
            onSubmit={handleShare}
            className="flex flex-col gap-3 sm:flex-row sm:items-center"
          >
            <input
              type="text"
              required
              value={recipient}
              onChange={(e) => setRecipient(e.target.value)}
              placeholder="Recipient email or username"
              className="flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none"
            />
            <select
              value={shareLevel}
              onChange={(e) => setShareLevel(e.target.value)}
              aria-label="Permission level"
              className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700 focus:border-indigo-500 focus:outline-none sm:w-36"
            >
              <option value="view">View only</option>
              <option value="edit">Can edit</option>
            </select>
            <button
              type="submit"
              disabled={sharing}
              className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700 disabled:opacity-50"
            >
              <UserPlus className="h-4 w-4" />
              {sharing ? "Sharing..." : "Share"}
            </button>
          </form>

          {permissions.length === 0 ? (
            <p className="rounded-lg bg-slate-50 px-4 py-4 text-center text-xs text-slate-500">
              This document is private and not shared with anyone yet.
            </p>
          ) : (
            <ul className="divide-y divide-slate-100">
              {permissions.map((perm) => (
                <li
                  key={perm.id}
                  className="flex flex-wrap items-center justify-between gap-3 py-3"
                >
                  <div>
                    <p className="text-sm font-medium text-slate-900">
                      {perm.username}
                    </p>
                    <p className="text-xs text-slate-500">{perm.email}</p>
                  </div>

                  <div className="flex items-center gap-2">
                    <select
                      value={perm.permission}
                      onChange={(e) =>
                        handleChangePermission(perm.user_id, e.target.value)
                      }
                      aria-label={`Change permission for ${perm.username}`}
                      className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 focus:border-indigo-500 focus:outline-none"
                    >
                      <option value="view">View</option>
                      <option value="edit">Edit</option>
                    </select>
                    <button
                      type="button"
                      onClick={() => handleRevoke(perm.user_id, perm.username)}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-200 px-2.5 py-1.5 text-xs font-medium text-rose-600 hover:bg-rose-50"
                    >
                      <UserMinus className="h-3.5 w-3.5" />
                      Revoke
                    </button>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {/* Owner-only Delete Zone */}
      {isOwner && (
        <section className="rounded-2xl border border-rose-200 bg-rose-50/50 p-6">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-rose-900">
                Delete Document
              </h2>
              <p className="mt-0.5 text-xs text-rose-700">
                Permanently deletes this document and revokes all shared access.
              </p>
            </div>
            {confirmDelete ? (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleDelete}
                  disabled={deleting}
                  className="rounded-lg bg-rose-600 px-4 py-2 text-xs font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
                >
                  {deleting ? "Deleting..." : "Confirm permanent delete"}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmDelete(false)}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmDelete(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-rose-300 bg-white px-4 py-2 text-xs font-semibold text-rose-700 hover:bg-rose-100"
              >
                <Trash2 className="h-4 w-4" />
                Delete document
              </button>
            )}
          </div>
        </section>
      )}
    </div>
  );
}
