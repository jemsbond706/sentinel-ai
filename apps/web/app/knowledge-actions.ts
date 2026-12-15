"use server";

import { redirect } from "next/navigation";
import { categories } from "./knowledge-copy";
import type { Locale } from "./messages";
import { inventoryRequest, requestOrigin } from "./session";

const MAX_BYTES = 10 * 1024 * 1024;
const types: Record<string, string> = { pdf: "application/pdf", txt: "text/plain" };

export type AskSource = {
  label: string | null; document_id: string; title: string; category: string; page: number | null;
  excerpt: string; similarity: number | null; keyword_coverage: number; flagged: boolean;
};
export type AskResult = {
  status: "answered" | "insufficient_evidence" | "ai_unavailable";
  answer: string | null; assumptions: string[]; recommendations: string[]; verified_findings: string[];
  sources: AskSource[]; withheld_sources: number; warnings: string[]; cited?: string[];
  confidence: "high" | "medium" | "low" | "none"; grounded: boolean; retrieval: "hybrid" | "keyword";
  model: string | null; ai_error?: string;
};
export type AskState = { result?: AskResult; error?: "limited" | "error"; question?: string };

export async function askQuestion(_previous: AskState, form: FormData): Promise<AskState> {
  if (!(await requestOrigin())) return { error: "error" };
  const question = String(form.get("question") ?? "").trim();
  const category = String(form.get("category") ?? "");
  if (question.length < 2 || question.length > 1000) return { error: "error", question };
  const response = await inventoryRequest("/knowledge/ask", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      query: question,
      category: (categories as readonly string[]).includes(category) ? category : null,
    }),
  });
  if (response?.status === 429) return { error: "limited", question };
  if (!response?.ok) return { error: "error", question };
  return { result: (await response.json()) as AskResult, question };
}

export async function uploadDocument(locale: Locale, form: FormData) {
  const back = (result: string): never => redirect(`/${locale}/knowledge?result=${result}`);
  if (!(await requestOrigin())) back("error");
  const file = form.get("file");
  const category = String(form.get("category") ?? "");
  const title = String(form.get("title") ?? "").trim().slice(0, 200);
  if (!(file instanceof File) || !file.size || !(categories as readonly string[]).includes(category)) back("error");
  const upload = file as File;
  if (upload.size > MAX_BYTES) back("too_large");
  const extension = upload.name.split(".").pop()?.toLowerCase() ?? "";
  if (!types[extension]) back("unsupported");
  const query = new URLSearchParams({ filename: upload.name.slice(-200), category });
  if (title) query.set("title", title);
  const response = await inventoryRequest(`/knowledge/documents?${query}`, {
    method: "POST",
    headers: { "Content-Type": types[extension] },
    body: Buffer.from(await upload.arrayBuffer()),
  });
  const status = response?.status;
  back(status === 202 ? "uploaded" : status === 409 ? "duplicate" : status === 413 ? "too_large"
    : status === 415 ? "unsupported" : status === 422 ? "unparseable" : "error");
}

export async function deleteDocument(locale: Locale, id: string) {
  if (!(await requestOrigin()) || !/^[0-9a-f-]{36}$/i.test(id)) redirect(`/${locale}/knowledge?result=error`);
  const response = await inventoryRequest(`/knowledge/documents/${id}`, { method: "DELETE" });
  redirect(`/${locale}/knowledge?result=${response?.status === 204 ? "deleted" : "error"}`);
}

export async function reindexKnowledge(locale: Locale, page: "knowledge" | "ai-models") {
  if (!(await requestOrigin())) redirect(`/${locale}/${page}?result=error`);
  const response = await inventoryRequest("/knowledge/reindex", { method: "POST" });
  redirect(`/${locale}/${page}?result=${response?.status === 202 ? "reindex" : "error"}`);
}

export async function saveModels(locale: Locale, form: FormData) {
  if (!(await requestOrigin())) redirect(`/${locale}/ai-models?result=error`);
  const response = await inventoryRequest("/ai/settings", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      chat_model: String(form.get("chat_model") ?? ""),
      embedding_model: String(form.get("embedding_model") ?? ""),
    }),
  });
  redirect(`/${locale}/ai-models?result=${response?.ok ? "saved" : "error"}`);
}
