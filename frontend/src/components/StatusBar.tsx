interface StatusBarProps {
  isDemoMode: boolean;
  username: string | null;
}

export function StatusBar({ isDemoMode, username }: StatusBarProps) {
  const facts: Array<[string, string]> = [
    ["mode", isDemoMode ? "demo" : username ? `signed in, ${username}` : "local"],
    ["actions", "read-only (SG-04)"],
    ["telemetry", "none"],
    ["version", "4.0"],
  ];
  return (
    <footer
      data-testid="workbench-status-bar"
      className="flex shrink-0 gap-x-8 overflow-hidden border-t border-line bg-bar px-4 py-2 font-mono text-2xs whitespace-nowrap text-dim md:px-7"
    >
      {facts.map(([name, value]) => (
        <span key={name}>
          {name} <span className="text-body">{value}</span>
        </span>
      ))}
    </footer>
  );
}
