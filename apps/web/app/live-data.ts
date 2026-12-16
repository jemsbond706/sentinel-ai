import { inventoryRequest } from "./session";

/** Server-side first picture for a live map; the client then polls the same feed. Null when it cannot be read. */
export async function loadLive<T>(path: string): Promise<T | null> {
  try {
    const response = await inventoryRequest(path);
    return response?.ok ? ((await response.json()) as T) : null;
  } catch {
    return null;
  }
}
