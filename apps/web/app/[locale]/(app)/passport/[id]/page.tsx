import { PassportView } from "../../../../intel/assets";
import { intel, type IntelProps } from "../../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, (_, __, id) => <PassportView key={id} id={id} />);
}
