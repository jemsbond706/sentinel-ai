import { PurpleLab } from "../../../intel/purple-lab";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  // Shared by the Blue and Red Team menus: the workspace comes from the link.
  return intel(props, () => <PurpleLab />);
}
