import { Briefings } from "../../../intel/desk";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <Briefings />);
}
