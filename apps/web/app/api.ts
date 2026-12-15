import { inventoryRequest } from "./session";

export type Loaded<T> = { data: T | null; status: number | null };

export async function load<T>(path: string): Promise<Loaded<T>> {
  const response = await inventoryRequest(path);
  if (!response) return { data: null, status: null };
  return { data: response.ok ? await response.json() as T : null, status: response.status };
}
