import { Scores } from "../../../intel/assets";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <Scores />, "system");
}
