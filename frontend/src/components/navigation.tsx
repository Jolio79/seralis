import {
  Activity,
  BookOpen,
  FileCheck2,
  FolderInput,
  Home,
  Laptop,
  LayoutDashboard,
  Network,
  Radio,
  Server,
  ShieldCheck,
  Target,
  type LucideIcon,
} from "lucide-react";

export type ScreenKey =
  | "home"
  | "import"
  | "dashboard"
  | "networkmap"
  | "pqc"
  | "reports"
  | "link"
  | "casestudy"
  | "corenet"
  | "telemetry"
  | "hostsec"
  | "method";

export type DoorKey = "home" | "audit" | "telecom" | "security";

export interface NavItemDef {
  key: ScreenKey;
  door: DoorKey;
  /** Name in the menu. */
  label: string;
  /** Title of the page. Screens that write their own header leave it out. */
  title?: string;
  /** One sentence under the title: what the page answers. */
  intro?: string;
  /** Words that also find the page with Ctrl+K. */
  keywords: string;
  icon: LucideIcon;
}

export const DOORS: ReadonlyArray<{ key: DoorKey; label: string; first: ScreenKey }> = [
  { key: "home", label: "Home", first: "home" },
  { key: "audit", label: "Audit", first: "import" },
  { key: "telecom", label: "Telecom", first: "casestudy" },
  { key: "security", label: "Security", first: "hostsec" },
];

export const ALL_NAV_ITEMS: readonly NavItemDef[] = [
  { key: "home", door: "home", label: "Home", keywords: "home start", icon: Home },
  {
    key: "import",
    door: "audit",
    label: "Import",
    title: "Import configurations",
    intro: "Drop your router files, or open the sample audit without importing anything.",
    keywords: "sign in import upload demo sample",
    icon: FolderInput,
  },
  {
    key: "dashboard",
    door: "audit",
    label: "Audit & diff",
    title: "Configuration audit",
    intro: "See what is wrong, before and after the fix.",
    keywords: "audit diff topology findings 3d",
    icon: LayoutDashboard,
  },
  {
    key: "networkmap",
    door: "audit",
    label: "Network map",
    title: "End-to-end network map",
    intro: "Follow a path from access to core, with its latency.",
    keywords: "map e2e access transport core latency",
    icon: Network,
  },
  {
    key: "pqc",
    door: "audit",
    label: "Post-quantum",
    title: "Post-quantum",
    intro: "Find the cryptography a quantum computer will break, and the date to replace it.",
    keywords: "pqc cbom quantum nist cyclonedx sarif",
    icon: ShieldCheck,
  },
  {
    key: "reports",
    door: "audit",
    label: "Report & purge",
    title: "Signed report and purge",
    intro: "Create the signed PDF, then erase the engagement data.",
    keywords: "report pdf pades purge evidence",
    icon: FileCheck2,
  },
  {
    key: "casestudy",
    door: "telecom",
    label: "Case study",
    title: "Why rain decides whether a link works",
    intro: "One radio link, three climates, three results.",
    keywords: "case study microwave rain availability equatorial itu",
    icon: BookOpen,
  },
  {
    key: "link",
    door: "telecom",
    label: "Link budget",
    title: "Radio link budget",
    intro: "A simple clear-sky, free-space calculation that shows the principle.",
    keywords: "radio microwave fresnel link margin telecom",
    icon: Radio,
  },
  {
    key: "corenet",
    door: "telecom",
    label: "Core network",
    title: "Operator core network",
    intro: "Check transport, 5G timing, addressing and disaster recovery.",
    keywords: "mpls srv6 ptp 5g cgnat ipam disaster recovery core operator",
    icon: Server,
  },
  {
    key: "telemetry",
    door: "telecom",
    label: "Monitoring & SLA",
    title: "Monitoring and service level",
    intro: "Trace faults across network layers to one cause, and prove availability.",
    keywords: "monitoring telemetry sla optical fibre drift openmetrics",
    icon: Activity,
  },
  {
    key: "hostsec",
    door: "security",
    label: "Host hardening",
    title: "Host hardening",
    intro: "Check a Windows or Linux host and prepare a reversible fix.",
    keywords: "windows linux cis hardening host ports",
    icon: Laptop,
  },
  {
    key: "method",
    door: "security",
    label: "Authorised testing",
    title: "Authorised security testing",
    intro: "How the private edition frames bug bounty work.",
    keywords: "bug bounty method scope evidence report authorised",
    icon: Target,
  },
];

export function navItem(key: ScreenKey): NavItemDef {
  return ALL_NAV_ITEMS.find((i) => i.key === key) ?? ALL_NAV_ITEMS[0];
}

export function doorLabel(key: DoorKey): string {
  return DOORS.find((d) => d.key === key)?.label ?? "";
}
