/**
 * Formatting helpers for file sizes, dates, and MIME badges.
 */

export function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  if (!Number.isFinite(bytes) || bytes < 0) return "—";
  const units = ["B", "KB", "MB", "GB"];
  const index = Math.min(
    Math.floor(Math.log(bytes) / Math.log(1024)),
    units.length - 1
  );
  const value = bytes / 1024 ** index;
  return `${value.toFixed(index === 0 ? 0 : 1)} ${units[index]}`;
}

export function formatDate(isoString) {
  if (!isoString) return "—";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return "—";
  return new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  }).format(date);
}

export function getFileTypeLabel(contentType) {
  if (!contentType) return "FILE";
  const lower = contentType.toLowerCase();
  if (lower === "application/pdf") return "PDF";
  if (lower.startsWith("image/")) return lower.replace("image/", "").toUpperCase();
  if (lower === "text/plain") return "TXT";
  if (lower === "text/markdown") return "MD";
  if (lower === "text/csv") return "CSV";
  if (lower === "application/json") return "JSON";
  if (lower.includes("wordprocessingml")) return "DOCX";
  if (lower.includes("spreadsheetml")) return "XLSX";
  return "DOC";
}

export function getAccessBadgeClasses(accessLevel) {
  switch (accessLevel) {
    case "owner":
      return "bg-indigo-50 text-indigo-700 ring-1 ring-indigo-200";
    case "edit":
      return "bg-emerald-50 text-emerald-700 ring-1 ring-emerald-200";
    case "view":
      return "bg-slate-100 text-slate-700 ring-1 ring-slate-200";
    default:
      return "bg-slate-100 text-slate-600";
  }
}
