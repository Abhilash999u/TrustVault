import { useState } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  FileUp,
  ShieldAlert,
  UploadCloud,
} from "lucide-react";
import { checkDuplicateDocument, uploadWithProgress } from "../api/client";
import { formatBytes, formatDate } from "../utils/format";

const ALLOWED_EXTENSIONS_LABEL =
  ".pdf, .txt, .md, .csv, .json, .png, .jpg, .jpeg, .webp, .docx, .xlsx";

export default function UploadDocumentPage() {
  const [selectedFile, setSelectedFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [progress, setProgress] = useState(0);
  const [checkingDuplicate, setCheckingDuplicate] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [error, setError] = useState("");
  const [uploadedDoc, setUploadedDoc] = useState(null);
  const [duplicateMatches, setDuplicateMatches] = useState(null);

  const handleFilePick = (file) => {
    setError("");
    setUploadedDoc(null);
    setDuplicateMatches(null);
    setProgress(0);
    setSelectedFile(file || null);
  };

  const handleDrop = (event) => {
    event.preventDefault();
    setDragActive(false);
    const file = event.dataTransfer.files?.[0];
    if (file) handleFilePick(file);
  };

  const performUpload = async (file, allowDuplicate) => {
    setError("");
    setUploading(true);
    setProgress(0);

    try {
      const endpoint = allowDuplicate
        ? "/documents?allow_duplicate=true"
        : "/documents?allow_duplicate=false";
      const result = await uploadWithProgress(endpoint, file, setProgress);
      setProgress(100);
      setUploadedDoc(result);
      setSelectedFile(null);
      setDuplicateMatches(null);
    } catch (err) {
      setError(err.message || "Document upload failed.");
    } finally {
      setUploading(false);
    }
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    if (!selectedFile) {
      setError("Please select a file to upload.");
      return;
    }

    setError("");
    setDuplicateMatches(null);

    let precheckResult = null;
    if (selectedFile.size > 0) {
      setCheckingDuplicate(true);
      try {
        precheckResult = await checkDuplicateDocument(selectedFile);
      } catch {
        // Fallback cleanly to server-side duplicate check on upload.
        precheckResult = null;
      } finally {
        setCheckingDuplicate(false);
      }
    }

    if (precheckResult?.is_duplicate && precheckResult.duplicates?.length > 0) {
      setDuplicateMatches(precheckResult.duplicates);
      return;
    }

    await performUpload(selectedFile, precheckResult !== null);
  };

  const handleCancelDuplicate = () => {
    handleFilePick(null);
  };

  const handleUploadCopyAnyway = async () => {
    if (!selectedFile) return;
    await performUpload(selectedFile, true);
  };

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-900">
          Upload Document
        </h1>
        <p className="mt-1 text-sm text-slate-600">
          Files are validated for signature &amp; size and stored privately outside
          any public folder.
        </p>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-700">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {duplicateMatches && (
        <div className="rounded-xl border border-amber-200 bg-amber-50 p-5">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-600" />
            <div className="flex-1 space-y-3">
              <div>
                <h2 className="text-sm font-semibold text-amber-950">
                  Duplicate content detected
                </h2>
                <p className="mt-1 text-xs text-amber-900">
                  A file with identical SHA-256 content already exists in your vault:
                </p>
              </div>
              <ul className="space-y-1.5 rounded-lg border border-amber-200 bg-white/80 px-3 py-2 text-xs text-slate-700">
                {duplicateMatches.map((match) => (
                  <li key={match.id} className="flex flex-wrap items-center justify-between gap-2">
                    <Link
                      to={`/documents/${match.id}`}
                      className="font-semibold text-indigo-600 hover:underline"
                    >
                      {match.original_filename}
                    </Link>
                    <span className="text-slate-500">
                      {formatBytes(match.file_size)} • {formatDate(match.created_at)}
                    </span>
                  </li>
                ))}
              </ul>
              <div className="flex flex-wrap gap-2.5">
                <button
                  type="button"
                  onClick={handleCancelDuplicate}
                  disabled={uploading}
                  className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-50"
                >
                  Cancel upload
                </button>
                <button
                  type="button"
                  onClick={handleUploadCopyAnyway}
                  disabled={uploading}
                  className="rounded-lg bg-amber-600 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-amber-700 disabled:opacity-50"
                >
                  {uploading ? `Uploading (${progress}%)...` : "Upload another copy"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {uploadedDoc && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-5">
          <div className="flex items-start gap-3">
            <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600" />
            <div className="flex-1">
              <h2 className="text-sm font-semibold text-emerald-900">
                Upload complete: {uploadedDoc.original_filename}
              </h2>
              <p className="mt-1 text-xs text-emerald-800">
                {formatBytes(uploadedDoc.file_size)} • {uploadedDoc.content_type}
              </p>
              <div className="mt-3 flex flex-wrap gap-3">
                <Link
                  to={`/documents/${uploadedDoc.id}`}
                  className="rounded-lg bg-emerald-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-800"
                >
                  Open document details
                </Link>
                <Link
                  to="/documents"
                  className="rounded-lg border border-emerald-300 bg-white px-3 py-1.5 text-xs font-semibold text-emerald-800 hover:bg-emerald-100"
                >
                  Go to My Documents
                </Link>
              </div>
            </div>
          </div>
        </div>
      )}

      <form
        onSubmit={handleSubmit}
        className="space-y-5 rounded-2xl border border-slate-200 bg-white p-6 shadow-2xs"
      >
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={handleDrop}
          className={`rounded-xl border-2 border-dashed p-8 text-center transition-colors ${
            dragActive
              ? "border-indigo-500 bg-indigo-50/60"
              : "border-slate-300 bg-slate-50/70 hover:border-slate-400"
          }`}
        >
          <UploadCloud className="mx-auto h-10 w-10 text-indigo-500" />
          <p className="mt-3 text-sm font-medium text-slate-900">
            Drag and drop a file here, or choose from your device
          </p>
          <p className="mt-1 text-xs text-slate-500">
            Allowed: {ALLOWED_EXTENSIONS_LABEL} (Max 10 MB)
          </p>

          <label className="mt-4 inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-xs font-semibold text-slate-700 shadow-2xs hover:bg-slate-50">
            <FileUp className="h-4 w-4" />
            Choose file
            <input
              type="file"
              className="hidden"
              onChange={(e) => handleFilePick(e.target.files?.[0])}
            />
          </label>
        </div>

        {selectedFile && (
          <div className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm">
            <div className="min-w-0">
              <p className="truncate font-medium text-slate-900">
                {selectedFile.name}
              </p>
              <p className="text-xs text-slate-500">
                {formatBytes(selectedFile.size)}
              </p>
            </div>
            <button
              type="button"
              onClick={() => handleFilePick(null)}
              disabled={uploading || checkingDuplicate}
              className="text-xs font-medium text-slate-500 hover:text-slate-800 disabled:opacity-50"
            >
              Remove
            </button>
          </div>
        )}

        {(uploading || progress > 0) && (
          <div className="space-y-1.5">
            <div className="flex justify-between text-xs font-medium text-slate-600">
              <span>{uploading ? "Uploading securely..." : "Uploaded"}</span>
              <span>{progress}%</span>
            </div>
            <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-100">
              <div
                className="h-full rounded-full bg-indigo-600 transition-all duration-150"
                style={{ width: `${progress}%` }}
              />
            </div>
          </div>
        )}

        <button
          type="submit"
          disabled={!selectedFile || uploading || checkingDuplicate}
          className="w-full rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white shadow-xs transition-colors hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {checkingDuplicate
            ? "Checking for duplicates..."
            : uploading
            ? `Uploading (${progress}%)...`
            : "Upload to TrustVault"}
        </button>
      </form>
    </div>
  );
}
