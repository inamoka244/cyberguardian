"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { z } from "zod";
import { Plus } from "lucide-react";
import { Button, Dialog, DialogClose, DialogContent, DialogTrigger, FieldError, Input, Label, Textarea, useToast } from "@/components/ui";
import { describeError, proxySend } from "@/lib/api-client";

const websiteSchema = z.object({
  name: z.string().trim().min(1, "Give this website a name").max(120, "Name is too long"),
  target: z
    .string()
    .trim()
    .min(3, "Enter a hostname such as example.com")
    .max(253, "Hostname is too long")
    .refine((v) => !/\s/.test(v), "Hostnames cannot contain spaces")
    .refine((v) => !/(^|\/\/)[^/]*@/.test(v), "Credentials in URLs are not allowed")
    .refine((v) => !/^localhost$|\.localhost$|^127\.|^10\.|^192\.168\.|^169\.254\.|^0\.|^172\.(1[6-9]|2\d|3[01])\./i.test(v.replace(/^https?:\/\//, "")), "Local and private addresses cannot be scanned"),
});

const repoSchema = z.object({
  name: z.string().trim().min(1, "Give this repository a name").max(120, "Name is too long"),
  target: z
    .string()
    .trim()
    .min(3, "Enter owner/repository or a GitHub URL")
    .max(200)
    .regex(/^(?:https?:\/\/(?:www\.)?github\.com\/)?[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?\/[A-Za-z0-9._-]{1,100}(?:\.git)?\/?$/, "Use owner/repository or https://github.com/owner/repository"),
  token: z
    .string()
    .trim()
    .max(512)
    .regex(/^(?:ghp_|github_pat_|gho_|ghu_)[A-Za-z0-9_]+$/, "Use a GitHub fine-grained or classic token (starts with ghp_ or github_pat_)")
    .optional()
    .or(z.literal("")),
});

type FormState = Record<string, string> | null;

export function AddAssetDialog({ kind }: { kind: "website" | "github_repository" }) {
  const router = useRouter();
  const { toast } = useToast();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState<FormState>(null);

  async function submit(formData: FormData) {
    const schema = kind === "website" ? websiteSchema : repoSchema;
    const parsed = schema.safeParse(Object.fromEntries(formData.entries()));
    if (!parsed.success) {
      const errs: Record<string, string> = {};
      for (const issue of parsed.error.issues) errs[issue.path.join(".")] = issue.message;
      setErrors(errs);
      return;
    }
    setErrors(null);
    setBusy(true);
    try {
      const body = await proxySend<{ id: string }>("POST", "/assets", { type: kind, name: parsed.data.name, target: parsed.data.target });
      const token = (parsed.data as { token?: string }).token || undefined;
      if (token) {
        // Per-scan tokens are never stored on an asset; keep it for the first scan in this session only.
        try {
          sessionStorage.setItem(`cg:token:${body.id}`, token);
        } catch {
          // storage unavailable: the token is simply not reused
        }
      }
      toast({ title: "Asset added", description: kind === "website" ? "Run a scan to check its configuration." : "Run an audit to check the repository.", tone: "success" });
      setOpen(false);
      router.refresh();
    } catch (err) {
      setErrors({ _form: describeError(err) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(o) => { setOpen(o); if (!o) setErrors(null); }}>
      <DialogTrigger asChild>
        <Button>
          <Plus aria-hidden /> Add {kind === "website" ? "website" : "repository"}
        </Button>
      </DialogTrigger>
      <DialogContent
        title={kind === "website" ? "Add a website to monitor" : "Add a GitHub repository to audit"}
        description={kind === "website" ? "Only public websites you own or are authorized to assess. Local and private addresses are refused." : "Public repositories work without a token. Private repositories need a read-only fine-grained token, which is used for the scan only and never stored."}
      >
        <form action={submit} className="space-y-4" noValidate>
          <div>
            <Label htmlFor={`${kind}-name`}>Name</Label>
            <Input id={`${kind}-name`} name="name" placeholder={kind === "website" ? "Company website" : "My service"} aria-describedby={errors?.name ? `${kind}-name-error` : undefined} invalid={Boolean(errors?.name)} />
            <FieldError id={`${kind}-name-error`}>{errors?.name}</FieldError>
          </div>
          <div>
            <Label htmlFor={`${kind}-target`} hint={kind === "website" ? "Hostname only, for example example.com or www.example.com" : "owner/repository, for example octocat/Hello-World"}>
              {kind === "website" ? "Hostname" : "Repository"}
            </Label>
            <Input id={`${kind}-target`} name="target" placeholder={kind === "website" ? "example.com" : "owner/repository"} aria-describedby={errors?.target ? `${kind}-target-error` : undefined} invalid={Boolean(errors?.target)} />
            <FieldError id={`${kind}-target-error`}>{errors?.target}</FieldError>
          </div>
          {kind === "github_repository" ? (
            <div>
              <Label htmlFor="repo-token" hint="Optional. Read-only access to Contents, Metadata and Actions is enough. Leave empty for public repositories.">
                GitHub token (not stored)
              </Label>
              <Textarea id="repo-token" name="token" rows={2} placeholder="github_pat_…" invalid={Boolean(errors?.token)} />
              <FieldError id="repo-token-error">{errors?.token}</FieldError>
            </div>
          ) : null}
          {errors?._form ? <FieldError>{errors._form}</FieldError> : null}
          <div className="flex justify-end gap-2 pt-2">
            <DialogClose asChild>
              <Button variant="ghost" type="button">Cancel</Button>
            </DialogClose>
            <Button type="submit" loading={busy}>Add asset</Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export { websiteSchema, repoSchema };
