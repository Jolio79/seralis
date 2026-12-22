import { zodResolver } from "@hookform/resolvers/zod";
import { Lock, Play, ShieldCheck, Upload } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import type { PqcProfile } from "../../api/client";

const loginSchema = z.object({
  username: z.string().min(2, "Username required"),
  password: z.string().min(8, "Password needs 8 characters or more"),
  totpCode: z.string().optional(),
});

type LoginFormValues = z.infer<typeof loginSchema>;

interface ImportScreenProps {
  isAuthenticated: boolean;
  username: string | null;
  isDemoMode: boolean;
  onStartDemo: () => void;
  onLogin: (username: string, password: string, totpCode?: string) => Promise<void>;
  onUploadAudit: (payload: {
    files: File[];
    auditorOrg: string;
    clientOrg: string;
    pqcProfile: PqcProfile;
    anonymize: boolean;
  }) => Promise<void>;
}

export function ImportScreen({
  isAuthenticated,
  username,
  isDemoMode,
  onStartDemo,
  onLogin,
  onUploadAudit,
}: ImportScreenProps) {
  const [authError, setAuthError] = useState<string | null>(null);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [auditorOrg, setAuditorOrg] = useState("Seralis Advisory");
  const [clientOrg, setClientOrg] = useState("Client Confidentiel");
  const [pqcProfile, setPqcProfile] = useState<PqcProfile>("standard");
  const [anonymize, setAnonymize] = useState(true);
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);

  const {
    register,
    handleSubmit,
    formState: { errors, isSubmitting },
  } = useForm<LoginFormValues>({ resolver: zodResolver(loginSchema) });

  const submitLogin = async (values: LoginFormValues) => {
    setAuthError(null);
    try {
      await onLogin(values.username, values.password, values.totpCode || undefined);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Sign-in failed");
    }
  };

  const submitUpload = async () => {
    if (selectedFiles.length === 0) {
      setUploadStatus("Select at least one file (.cfg, .rsc, .conf, .zip).");
      return;
    }
    setUploadStatus("Analysing on this computer...");
    try {
      await onUploadAudit({
        files: selectedFiles,
        auditorOrg,
        clientOrg,
        pqcProfile,
        anonymize,
      });
      setUploadStatus("Audit done. The dashboard shows it.");
    } catch (err) {
      setUploadStatus(err instanceof Error ? err.message : "The audit failed.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-line bg-panel p-6 text-ink">
        <div className="flex flex-col justify-between gap-4 md:flex-row md:items-center">
          <div className="space-y-1.5">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-accent/50 bg-accent/12 px-2.5 py-0.5 font-mono text-2xs font-semibold text-accent">
              <ShieldCheck className="h-3.5 w-3.5" /> Everything stays on your computer
            </span>
            <h2 className="text-xl font-bold tracking-tight">
              See a full audit in 10 seconds, without an account
            </h2>
            <p className="max-w-2xl text-sm text-body">
              Load a synthetic multi-vendor network (Cisco IOS, Huawei VRP, Juniper Junos,
              ZTE ZXROS, MikroTik RouterOS) with a before and after diff, a CycloneDX 1.7 CBOM and
              a NIST IR 8547 score.
            </p>
          </div>
          <button
            type="button"
            onClick={onStartDemo}
            className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-accent px-5 py-3 text-sm font-bold text-on-accent shadow-sm transition hover:bg-accent-strong"
          >
            <Play className="h-4 w-4" />
            Open the sample audit
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="seralis-panel rounded-xl p-5">
          <div className="mb-4 flex items-center gap-2">
            <Lock className="h-4 w-4 text-soft" />
            <h3 className="text-base font-semibold">Local sign-in (Argon2id + TOTP 2FA)</h3>
          </div>

          {isAuthenticated && !isDemoMode ? (
            <p className="rounded-md bg-raised p-3 text-sm text-ok">
              Signed in as <strong>{username}</strong>.
            </p>
          ) : (
            <form onSubmit={handleSubmit(submitLogin)} className="space-y-3" noValidate>
              <div>
                <label htmlFor="seralis-user" className="block text-xs font-medium">
                  Identifiant
                </label>
                <input
                  id="seralis-user"
                  {...register("username")}
                  className="mt-1 w-full rounded-md border border-line bg-transparent px-3 py-2 text-sm"
                  placeholder="admin"
                />
                {errors.username ? (
                  <p className="mt-1 text-xs text-alert">{errors.username.message}</p>
                ) : null}
              </div>

              <div>
                <label htmlFor="seralis-pass" className="block text-xs font-medium">
                  Password
                </label>
                <input
                  id="seralis-pass"
                  type="password"
                  {...register("password")}
                  className="mt-1 w-full rounded-md border border-line bg-transparent px-3 py-2 text-sm"
                />
                {errors.password ? (
                  <p className="mt-1 text-xs text-alert">{errors.password.message}</p>
                ) : null}
              </div>

              <div>
                <label htmlFor="seralis-totp" className="block text-xs font-medium">
                  TOTP code (only if you enabled it)
                </label>
                <input
                  id="seralis-totp"
                  {...register("totpCode")}
                  className="mt-1 w-full rounded-md border border-line bg-transparent px-3 py-2 font-mono text-sm"
                  placeholder="123456"
                />
              </div>

              {authError ? <p className="text-xs text-alert">{authError}</p> : null}

              <button
                type="submit"
                disabled={isSubmitting}
                className="w-full rounded-md border border-line-strong px-4 py-2 text-sm font-semibold text-ink hover:bg-raised"
              >
                Sign in to the local API
              </button>
            </form>
          )}
        </section>

        <section className="rounded-xl border border-line bg-field p-5">
          <div className="mb-4 flex items-center gap-2">
            <Upload className="h-4 w-4 text-soft" />
            <h3 className="text-base font-semibold">Import and anonymise configurations</h3>
          </div>

          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label htmlFor="auditor-org" className="block text-xs font-medium">
                  Organisation auditrice
                </label>
                <input
                  id="auditor-org"
                  value={auditorOrg}
                  onChange={(e) => setAuditorOrg(e.target.value)}
                  className="mt-1 w-full rounded-md border border-line bg-transparent px-3 py-1.5 text-sm"
                />
              </div>
              <div>
                <label htmlFor="client-org" className="block text-xs font-medium">
                  Organisation cliente
                </label>
                <input
                  id="client-org"
                  value={clientOrg}
                  onChange={(e) => setClientOrg(e.target.value)}
                  className="mt-1 w-full rounded-md border border-line bg-transparent px-3 py-1.5 text-sm"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="inline-flex items-center gap-2 text-xs font-medium">
                <input
                  type="checkbox"
                  checked={anonymize}
                  onChange={(e) => setAnonymize(e.target.checked)}
                />
                Anonymise with netconan, then check for leaks [SG-02]
              </label>
              <select
                aria-label="NIST IR 8547 profile"
                value={pqcProfile}
                onChange={(e) => setPqcProfile(e.target.value as PqcProfile)}
                className="rounded-md border border-line bg-transparent px-2.5 py-1 text-xs"
              >
                <option value="standard">NIST IR 8547 — Standard (2030/2035)</option>
                <option value="sensitive">NIST IR 8547 — Sensitive (2030/2031)</option>
              </select>
            </div>

            <input
              type="file"
              multiple
              accept=".cfg,.conf,.rsc,.txt,.zip"
              aria-label="Select network configurations"
              onChange={(e) => setSelectedFiles(Array.from(e.target.files ?? []))}
              className="block w-full rounded-md border border-dashed border-line-strong p-3 text-xs"
            />

            <button
              type="button"
              onClick={submitUpload}
              disabled={!isAuthenticated || isDemoMode}
              className="w-full rounded-md bg-accent px-4 py-2 text-sm font-semibold text-on-accent hover:bg-accent-strong disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isDemoMode
                ? "Upload is off in the static demo"
                : "Run the audit on this computer"}
            </button>
            {uploadStatus ? <p className="text-xs text-soft">{uploadStatus}</p> : null}
          </div>
        </section>
      </div>
    </div>
  );
}
