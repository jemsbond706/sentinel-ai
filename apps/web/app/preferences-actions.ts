"use server";

import { isMode, isTheme, type Mode, type Theme } from "./preferences";
import { inventoryRequest, requestOrigin } from "./session";

/**
 * Save the signed-in person's mode or theme on the account (PUT /preferences), so it follows them to
 * every browser. The cookie the shell writes stays as a fast local cache. Returns false when the API
 * refused or could not be reached; the choice still applies in this browser.
 */
export async function savePreferences(change: { mode?: Mode; theme?: Theme }): Promise<boolean> {
  if (!(await requestOrigin())) return false;
  const body: { mode?: Mode; theme?: Theme } = {};
  if (isMode(change?.mode)) body.mode = change.mode;
  if (isTheme(change?.theme)) body.theme = change.theme;
  if (!body.mode && !body.theme) return false;
  const response = await inventoryRequest("/preferences", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return Boolean(response?.ok);
}
