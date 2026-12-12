import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { UploadCloud } from "lucide-react";
import { apiRequest } from "../api/client";
import DocumentListView from "../components/DocumentListView";

export default function MyDocumentsPage() {
  const [data, setData] = useState({
    items: [],
    total: 0,
    page: 1,
    total_pages: 1,
  });
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [contentType, setContentType] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadDocuments = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: "9",
      });
      if (search.trim()) params.set("search", search.trim());
      if (contentType) params.set("content_type", contentType);

      const response = await apiRequest(`/documents?${params.toString()}`);
      setData(response);
    } catch (err) {
      setError(err.message || "Failed to load your documents.");
    } finally {
      setLoading(false);
    }
  }, [page, search, contentType]);

  useEffect(() => {
    loadDocuments();
  }, [loadDocuments]);

  const handleDelete = async (docId) => {
    await apiRequest(`/documents/${docId}`, { method: "DELETE" });
    await loadDocuments();
  };

  return (
    <DocumentListView
      title="My Documents"
      subtitle="Documents you own, stored privately with full permission control."
      documents={data.items}
      total={data.total}
      page={data.page}
      totalPages={data.total_pages}
      loading={loading}
      error={error}
      search={search}
      contentType={contentType}
      onSearchChange={(val) => {
        setSearch(val);
        setPage(1);
      }}
      onContentTypeChange={(val) => {
        setContentType(val);
        setPage(1);
      }}
      onPageChange={setPage}
      onDelete={handleDelete}
      emptyTitle="No documents found"
      emptyDescription="Upload a document or adjust your search and file-type filters."
      emptyAction={
        <Link
          to="/upload"
          className="inline-flex items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-700"
        >
          <UploadCloud className="h-4 w-4" />
          Upload document
        </Link>
      }
    />
  );
}
