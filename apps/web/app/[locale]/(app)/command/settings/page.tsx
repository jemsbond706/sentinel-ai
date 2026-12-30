import { CommandSettings } from "../../../../intel/command";
import { command, type IntelProps } from "../../../../intel/server";

export default function Page(props: IntelProps) {
  return command(props, () => <CommandSettings />);
}
