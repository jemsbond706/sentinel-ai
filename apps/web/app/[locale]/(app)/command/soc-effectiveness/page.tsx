import { SocEffectiveness } from "../../../../intel/grc";
import { grc, type GrcProps } from "../../../../intel/server";

export default function Page(props: GrcProps) {
  return grc(props, () => <SocEffectiveness />);
}
