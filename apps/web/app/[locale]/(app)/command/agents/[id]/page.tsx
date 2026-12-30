import { AgentPage } from "../../../../../intel/command-agents";
import { command, type IntelProps } from "../../../../../intel/server";

export default function Page(props: IntelProps) {
  return command(props, (_, id) => <AgentPage id={id} />);
}
