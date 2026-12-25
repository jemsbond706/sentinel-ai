export type AssetHit = { id: string; name: string; address: string };
export type SearchResult = { query: string; scope: string; status: number; rows: AssetHit[] };

export function currentResult(result: SearchResult | null, query: string, scope: string) {
  return result && result.query === query.trim() && result.scope === scope ? result : null;
}

export async function readAssets(response: Response | null): Promise<{ status: number; rows: AssetHit[] }> {
  if (!response?.ok) return { status: response?.status ?? 503, rows: [] };
  const rows: unknown = await response.json().catch(() => null);
  if (!Array.isArray(rows) || !rows.every(row => row && typeof row.id === "string"
    && typeof row.name === "string" && typeof row.address === "string")) {
    return { status: 502, rows: [] };
  }
  return { status: 200, rows: rows.map(({ id, name, address }) => ({ id, name, address })) };
}
