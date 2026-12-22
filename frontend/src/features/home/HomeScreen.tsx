import { FileSearch, Laptop, Lock, Play, Radio, ShieldCheck, type LucideIcon } from "lucide-react";
import type { ScreenKey } from "../../components/navigation";

const CARDS: ReadonlyArray<{ icon: LucideIcon; name: string; text: string; to: ScreenKey }> = [
  {
    icon: FileSearch,
    name: "Audit a network",
    text: "Read configurations from several vendors. See each fault, its fix and the rollback.",
    to: "import",
  },
  {
    icon: ShieldCheck,
    name: "Prepare for post-quantum",
    text: "List the cryptography in use and the date NIST wants it replaced.",
    to: "pqc",
  },
  {
    icon: Radio,
    name: "Telecom",
    text: "Study a radio link, check an operator core and track a service level.",
    to: "casestudy",
  },
  {
    icon: Laptop,
    name: "Security",
    text: "Check a Windows or Linux host, and see how authorised tests are framed.",
    to: "hostsec",
  },
];

export function HomeScreen({
  onNavigate,
  onStartDemo,
}: {
  onNavigate: (screen: ScreenKey) => void;
  onStartDemo: () => Promise<void>;
}) {
  return (
    <div data-testid="home-screen" className="space-y-8">
      <section className="max-w-[62ch]">
        <h1 className="text-3xl font-semibold tracking-[-0.02em] text-ink">Which of your routers will a quantum computer break?</h1>
        <p className="mt-3 text-sm text-body">
          Seralis reads exported configurations, finds weak and quantum-vulnerable cryptography, and signs a report your
          client can verify. It runs on your computer and never writes to a device.
        </p>
        <button
          type="button"
          onClick={() => void onStartDemo()}
          className="mt-5 inline-flex min-h-11 items-center gap-2 rounded-lg bg-accent px-5 text-sm font-semibold text-on-accent hover:bg-accent-strong"
        >
          <Play className="h-4 w-4" aria-hidden="true" />
          Open the sample audit
        </button>
      </section>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {CARDS.map(({ icon: Icon, name, text, to }) => (
          <section key={name} className="relative flex flex-col rounded-xl border border-line bg-panel p-6 hover:border-accent/50">
            <Icon className="h-6 w-6 text-accent" strokeWidth={1.7} aria-hidden="true" />
            <h2 className="mt-4 text-base font-semibold text-ink">{name}</h2>
            <p className="mt-1.5 flex-1 text-xs text-soft">{text}</p>
            <button
              type="button"
              aria-label={`Open: ${name}`}
              onClick={() => onNavigate(to)}
              className="mt-4 min-h-6 self-start text-xs text-accent after:absolute after:inset-0 after:rounded-xl"
            >
              Open
            </button>
          </section>
        ))}
      </div>

      <p className="flex max-w-[72ch] items-start gap-2 text-xs text-soft">
        <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        This is the public part of Seralis. A private edition holds the detailed radio, satellite and fibre
        models, and the tools for authorised security testing.
      </p>
    </div>
  );
}
