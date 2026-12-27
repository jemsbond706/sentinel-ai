import { KnowledgeGraph } from "../../../intel/twin";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (ask) => <KnowledgeGraph key={ask("value")} kind={ask("kind") || "asset"} value={ask("value")} />);
}
