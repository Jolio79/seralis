const STEPS = [
  {
    name: "Read the rules",
    text: "The programme sets the targets, the allowed techniques and the limits. Seralis records them before any test.",
    guard: "An out-of-scope address is refused.",
  },
  {
    name: "Observe",
    text: "Browse like a normal user, with your own accounts, to understand the application.",
    guard: "This step sends no automatic request.",
  },
  {
    name: "Write a hypothesis",
    text: "Each lead is one sentence you can check: who should not be able to do what.",
    guard: "A lead is not a finding.",
  },
  {
    name: "Verify",
    text: "Replay as few requests as possible, on your own data.",
    guard: "A tool that sends traffic stays locked until the programme allows it.",
  },
  {
    name: "Prove and report",
    text: "The report gives the impact, the steps to reproduce and the proposed fix.",
    guard: "A person reviews and sends the report. Seralis sends nothing by itself.",
  },
] as const;

export function MethodScreen() {
  return (
    <div data-testid="method-screen" className="space-y-6">
      <ol className="rounded-xl border border-line bg-panel">
        {STEPS.map(({ name, text, guard }, i) => (
          <li
            key={name}
            className="grid grid-cols-[2rem_1fr] gap-x-4 gap-y-2 border-line p-5 not-first:border-t lg:grid-cols-[2rem_3fr_2fr]"
          >
            <span className="font-mono text-sm text-accent">{i + 1}</span>
            <div>
              <h2 className="text-base font-semibold text-ink">{name}</h2>
              <p className="mt-1 text-xs text-body">{text}</p>
            </div>
            <p className="col-start-2 text-xs text-soft lg:col-start-3">{guard}</p>
          </li>
        ))}
      </ol>
      <p className="max-w-[72ch] text-xs text-soft">
        The data stays encrypted on the computer. The tools themselves are not published here, so that this repository
        does not hand out ready-made attacks.
      </p>
    </div>
  );
}
