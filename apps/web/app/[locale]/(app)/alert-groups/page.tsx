import { AlertGroups } from "../../../intel/alerts";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (ask) => <AlertGroups key={ask("open")} start={ask("open")} />);
}
