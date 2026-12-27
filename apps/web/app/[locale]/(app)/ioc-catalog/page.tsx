import { IocCatalog } from "../../../intel/ioc-catalog";
import { intel, type IntelProps } from "../../../intel/server";

export default function Page(props: IntelProps) {
  return intel(props, () => <IocCatalog />, "blue");
}
