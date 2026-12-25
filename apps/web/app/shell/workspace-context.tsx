"use client";

import { createContext, useContext } from "react";
import type { WorkspaceId } from "../workspaces";

/** Which workspace the screen is in and whose settings to use. Provided by the shell, which outlives the pages. */
export type WorkspaceState = { id: WorkspaceId | null; user: string; simulated: boolean };
export const WorkspaceContext = createContext<WorkspaceState>({ id: null, user: "", simulated: false });
export const useWorkspace = () => useContext(WorkspaceContext);
/** Key of one person's settings in one workspace of this browser. */
export const personalKey = (kind: string, state: Pick<WorkspaceState, "id" | "user">) => `nazar.${kind}.${state.user || "guest"}.${state.id ?? "all"}`;
