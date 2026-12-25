import { HealingView } from "../../../intel/defence";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <HealingView />, "system");
}
