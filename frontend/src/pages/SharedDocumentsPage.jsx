import { useCallback, useEffect, useState } from "react";
import { apiRequest } from "../api/client";
import DocumentListView from "../components/DocumentListView";

export default function SharedDocumentsPage() {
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

  const loadShared = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const params = new URLSearchParams({
        page: String(page),
        page_size: "9",
      });
      if (search.trim()) params.set("search", search.trim());
      if (contentType) params.set("content_type", contentType);

      const response = await apiRequest(`/documents/shared?${params.toString()}`);
      setData(response);
    } catch (err) {
      setError(err.message || "Failed to load shared documents.");
    } finally {
      setLoading(false);
    }
  }, [page, search, contentType]);

  useEffect(() => {
    loadShared();
  }, [loadShared]);

  useEffect(() => {
    const handleFocusOrVisible = () => {
      if (document.visibilityState === "visible") {
        loadShared();
      }
    };
    window.addEventListener("focus", loadShared);
    document.addEventListener("visibilitychange", handleFocusOrVisible);
    return () => {
      window.removeEventListener("focus", loadShared);
      document.removeEventListener("visibilitychange", handleFocusOrVisible);
    };
  }, [loadShared]);

  return (
    <DocumentListView
      title="Shared Documents"
      subtitle="Documents shared with you by other TrustVault users."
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
      showOwnerColumn
      emptyTitle="No shared documents"
      emptyDescription="When someone shares a document with you for viewing or editing, it will appear here."
    />
  );
}
