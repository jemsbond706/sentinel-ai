import { TwinView } from "../../../intel/twin";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <TwinView />, "system");
}
