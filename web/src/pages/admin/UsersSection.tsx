import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { Check, Copy, Eye, KeyRound, LogOut, Mail, Pencil, Power, RefreshCw, Search, ShieldCheck, UserPlus, Users, X } from "lucide-react";
import { SectionHeader } from "../../components/ui/SectionNav";
import { Panel } from "../../components/ui/PageShell";
import { Button } from "../../components/ui/Button";
import { ConfirmButton } from "../../components/ui/ConfirmButton";
import { Field, Input, Select } from "../../components/ui/Form";
import { Badge, Notice } from "../../components/ui/Badge";
import { EmptyState, Skeleton, Table, Td, Th } from "../../components/ui/Data";
import { Dialog } from "../../components/ui/Dialog";
import api, { getApiErrorMessage } from "../../utils/api";
import { formatInChicago } from "../../utils/timezone";
import { hasActionPermission, isAdministrator, type PermissionUser } from "../../utils/permissions";
import { toast } from "../../utils/toast";
import { startShadow } from "../../utils/shadow";
import { SearchableMultiSelect } from "../../components/SearchableMultiSelect";
import { RoleEditor, type RoleRecord } from "./RoleEditor";
import type { Catalog } from "./RoleGrants";

/** Sanitized directory row returned by the user-administration API. */
type UserRecord = {
  id: number;
  username: string;
  full_name?: string | null;
  job_title?: string | null;
  contact_info?: string | null;
  account_type: "individual" | "display";
  email?: string | null;
  email_verified: boolean;
  email_status: string;
  pending_email?: string | null;
  roles: string[];
  is_active: boolean;
  last_login_at?: string | null;
  last_activity_at?: string | null;
  invitation_pending?: boolean;
  /** Holds an elevated role (administrator, user administrator, or area moderator): only a full administrator may change it. */
  protected?: boolean;
};
type Invitation = { id: number; username: string; email: string; role: string; expires_at?: string | null };
type ResetRequest = { id: number; user_id: number; username: string; full_name?: string | null; account_type: string; email?: string | null; email_verified: boolean };
type EmailRequest = { id: number; user_id: number; username: string; full_name?: string | null; current_email?: string | null; requested_email: string };
type AdminUser = PermissionUser & { id?: number; allowed_site_types?: string[] };

const when = (value?: string | null) => value ? formatInChicago(value) : "Not recorded";

/**
 * Mutation that toasts its result and refreshes the given queries. Each capability below is gated by its own
 * action grant; the server enforces the same grants.
 */
function useAdminMutation<T, R = unknown>(mutationFn: (value: T) => Promise<R>, success: string, invalidate: QueryKey[], onDone?: (result: R) => void) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn,
    onSuccess: result => {
      toast({ tone: "success", title: success });
      invalidate.forEach(queryKey => queryClient.invalidateQueries({ queryKey }));
      onDone?.(result);
    },
    onError: error => toast({ tone: "danger", title: "Request failed", message: getApiErrorMessage(error) }),
  });
}

/** Account directory, invitations, display accounts, recovery reviews, and the role editor. */
export function UsersSection({ user }: { user: AdminUser | null }) {
  const canManageUsers = hasActionPermission(user, "identity.users.manage");
  const canManageRoles = hasActionPermission(user, "identity.roles.manage");
  const canReviewRecovery = hasActionPermission(user, "identity.recovery.review");
  const canApproveEmail = hasActionPermission(user, "identity.recovery-email.approve");
  const catalogQuery = useQuery({ queryKey: ["permission-catalog"], queryFn: () => api.get<Catalog>("/permissions/catalog").then(r => r.data), staleTime: 300000 });
  const catalog = catalogQuery.data;
  // Area moderators assign their area's roles without the rest of user management.
  const canModerate = !canManageUsers && Boolean(catalog?.areas.some(area => hasActionPermission(user, area.admin_permission)));
  const elevated = useMemo(() => new Set([...(catalog?.actions ?? []), ...(catalog?.pages ?? [])].filter(item => item.elevated).map(item => item.id)), [catalog]);

  const rolesQuery = useQuery({
    queryKey: ["admin-roles"],
    queryFn: () => api.get<RoleRecord[]>("/user-admin/roles").then(r => r.data),
    enabled: canManageUsers || canModerate,
  });
  const roleDefinitionsQuery = useQuery({
    queryKey: ["admin-role-definitions"],
    queryFn: () => api.get<RoleRecord[]>("/user-admin/role-definitions").then(r => r.data),
    enabled: canManageRoles,
  });
  const roles = rolesQuery.data || roleDefinitionsQuery.data || [];

  if (!canManageUsers && !canModerate && !canManageRoles && !canReviewRecovery && !canApproveEmail) {
    return (
      <div className="grid gap-5">
        <SectionHeader title="Users & roles" />
        <Notice>Your current permissions do not allow you to manage users. Ask an administrator to review your access.</Notice>
      </div>
    );
  }

  return (
    <div className="grid gap-5">
      <SectionHeader title="Users & roles" description="People and display accounts, invitations, account-recovery reviews, and role permissions." />
      {canManageUsers && <CreateAccounts user={user} roles={roles} />}
      {(canManageUsers || canModerate) && <Directory user={user} roles={rolesQuery.data || []} assignOnly={!canManageUsers} />}
      {canManageUsers && <Invitations />}
      {(canReviewRecovery || canApproveEmail) && <SecurityRequests user={user} canReviewRecovery={canReviewRecovery} canApproveEmail={canApproveEmail} />}
      {isAdministrator(user) && <PreviewAsRoles roles={roles} />}
      {canManageRoles && (
        <RoleEditor roles={roles} canDelete={hasActionPermission(user, "identity.roles.delete")}
          grantable={isAdministrator(user) ? null : new Set((user?.permissions ?? []).filter(id => !elevated.has(id)))}
          grantableSites={isAdministrator(user) ? null : new Set(user?.allowed_site_types ?? [])} />
      )}
    </div>
  );
}

/** Full administrators preview the app as any combination of roles without creating an account. */
function PreviewAsRoles({ roles }: { roles: RoleRecord[] }) {
  const [selected, setSelected] = useState<string[]>([]);
  return (
    <Panel title={<span className="inline-flex items-center gap-2"><Eye className="size-4 text-fg-muted" aria-hidden />Preview as roles</span>}
      description="See navigation, pages, and actions exactly as a user holding these roles would. Actions you take still run as you, limited to that access; stop from the banner.">
      <div className="flex flex-wrap items-end gap-3">
        <div className="w-full max-w-md">
          <SearchableMultiSelect label="Roles to preview" value={selected} placeholder="Choose roles"
            options={roles.map(role => ({ value: role.name, label: role.name }))} onChange={setSelected} />
        </div>
        <Button variant="primary" icon={Eye} disabled={!selected.length} onClick={() => startShadow(selected)}>Start preview</Button>
      </div>
    </Panel>
  );
}

function CreateAccounts({ user, roles }: { user: AdminUser | null; roles: RoleRecord[] }) {
  // The server lists only the roles this user may assign; elevated roles are left out for non-administrators.
  const assignable = roles.filter(role => isAdministrator(user) || !role.permissions.includes("system.admin"));
  const [invite, setInvite] = useState({ username: "", email: "", role: "analyst", ttl_hours: 72 });
  const [display, setDisplay] = useState({ username: "", full_name: "", password: "", role: "viewer" });
  const [inviteUrl, setInviteUrl] = useState("");

  const sendInvite = useAdminMutation(
    (data: typeof invite) => api.post<{ registration_url: string; delivery_status?: string }>("/user-admin/invitations", data).then(r => r.data),
    "Invitation created and email queued",
    [["admin-users"], ["admin-invitations"]],
    result => setInviteUrl(result.registration_url),
  );
  const createDisplay = useAdminMutation(
    (data: typeof display) => api.post("/user-admin/display-accounts", data),
    "Display account created",
    [["admin-users"]],
    () => setDisplay({ username: "", full_name: "", password: "", role: "viewer" }),
  );

  const roleOptions = assignable.map(role => <option key={role.name} value={role.name}>{role.name}</option>);

  return (
    <div className="grid gap-5 xl:grid-cols-2">
      <Panel title={<span className="inline-flex items-center gap-2"><Mail className="size-4 text-fg-muted" aria-hidden />Invite an individual</span>}
        description="The invitation is emailed and the user chooses their own password. An email address is required.">
        <form className="grid gap-3" onSubmit={(event: FormEvent) => { event.preventDefault(); setInviteUrl(""); sendInvite.mutate(invite); }}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Username" required><Input required minLength={3} maxLength={64} autoComplete="off" value={invite.username} onChange={e => setInvite({ ...invite, username: e.target.value })} /></Field>
            <Field label="Email address" required><Input required type="email" maxLength={254} value={invite.email} onChange={e => setInvite({ ...invite, email: e.target.value })} /></Field>
            <Field label="Role"><Select required value={invite.role} onChange={e => setInvite({ ...invite, role: e.target.value })}>{roleOptions}</Select></Field>
            <Field label="Link expires">
              <Select value={invite.ttl_hours} onChange={e => setInvite({ ...invite, ttl_hours: Number(e.target.value) })}>
                <option value={24}>In 24 hours</option><option value={72}>In 72 hours</option><option value={168}>In 7 days</option>
              </Select>
            </Field>
          </div>
          <Button type="submit" variant="primary" icon={Mail} loading={sendInvite.isPending} disabled={!roles.length} className="justify-self-start">Send invitation</Button>
        </form>
        {inviteUrl && (
          <div className="mt-3 grid gap-2">
            <p className="text-[11px] text-fg-muted">If the email does not arrive, share this registration link directly:</p>
            <div className="flex gap-2">
              <Input readOnly value={inviteUrl} aria-label="Invitation link" className="font-mono text-xs" onFocus={e => e.currentTarget.select()} />
              <Button icon={Copy} onClick={() => navigator.clipboard.writeText(inviteUrl).then(() => toast({ tone: "success", title: "Link copied" }))}>Copy</Button>
            </div>
          </div>
        )}
      </Panel>

      <Panel title={<span className="inline-flex items-center gap-2"><Users className="size-4 text-fg-muted" aria-hidden />Create a display account</span>}
        description="For TV and wall displays. Email is optional; an administrator resets forgotten passwords.">
        <form className="grid gap-3" onSubmit={(event: FormEvent) => { event.preventDefault(); createDisplay.mutate(display); }}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Account username" required><Input required minLength={3} maxLength={64} autoComplete="off" value={display.username} onChange={e => setDisplay({ ...display, username: e.target.value })} /></Field>
            <Field label="Screen or location name"><Input maxLength={200} value={display.full_name} onChange={e => setDisplay({ ...display, full_name: e.target.value })} /></Field>
            <Field label="Initial password" hint="At least 12 characters." required><Input required minLength={12} maxLength={256} type="password" autoComplete="new-password" value={display.password} onChange={e => setDisplay({ ...display, password: e.target.value })} /></Field>
            <Field label="Role"><Select required value={display.role} onChange={e => setDisplay({ ...display, role: e.target.value })}>{roleOptions}</Select></Field>
          </div>
          <Button type="submit" variant="primary" icon={UserPlus} loading={createDisplay.isPending} disabled={!roles.length} className="justify-self-start">Create display account</Button>
        </form>
      </Panel>
    </div>
  );
}

/** `roles` are the roles this user may assign. `assignOnly` (area moderators) shows only role assignment. */
function Directory({ user, roles, assignOnly = false }: { user: AdminUser | null; roles: RoleRecord[]; assignOnly?: boolean }) {
  const usersQuery = useQuery({ queryKey: ["admin-users"], queryFn: () => api.get<UserRecord[]>("/user-admin/users").then(r => r.data) });
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [editing, setEditing] = useState<UserRecord | null>(null);
  const [resetting, setResetting] = useState<string | null>(null);
  const isAdmin = isAdministrator(user);

  const changeRoles = useAdminMutation((data: { username: string; roles: string[] }) => api.put(`/user-admin/users/${encodeURIComponent(data.username)}/roles`, { roles: data.roles }), "Roles updated", [["admin-users"]]);
  const changeStatus = useAdminMutation((data: { username: string; is_active: boolean }) => api.patch(`/user-admin/users/${encodeURIComponent(data.username)}/status`, { is_active: data.is_active }), "Account status updated", [["admin-users"]]);
  const changeType = useAdminMutation((data: { username: string; account_type: string }) => api.patch(`/user-admin/users/${encodeURIComponent(data.username)}/account-type`, { account_type: data.account_type }), "Account type updated", [["admin-users"]]);
  const revokeSessions = useAdminMutation((username: string) => api.post(`/user-admin/users/${encodeURIComponent(username)}/revoke-sessions`), "All sessions revoked", [["admin-users"]]);

  const rows = useMemo(() => {
    const q = search.trim().toLocaleLowerCase();
    return (usersQuery.data || []).filter(row => {
      if (typeFilter !== "all" && row.account_type !== typeFilter) return false;
      if (statusFilter === "active" && !row.is_active) return false;
      if (statusFilter === "disabled" && row.is_active) return false;
      if (statusFilter === "email-missing" && row.email_status !== "missing") return false;
      return !q || [row.username, row.full_name, row.email, row.roles.join(" "), row.account_type].some(value => String(value || "").toLocaleLowerCase().includes(q));
    });
  }, [usersQuery.data, search, typeFilter, statusFilter]);

  return (
    <Panel flush title="Account directory" description={assignOnly ? "Assign and remove the roles of the areas you moderate." : "Search and manage people and display accounts."}
      action={<Button size="icon-sm" variant="ghost" icon={RefreshCw} aria-label="Refresh accounts" onClick={() => usersQuery.refetch()} />}>
      <div className="grid gap-3 border-b border-line px-5 py-3 md:grid-cols-[minmax(0,2fr)_repeat(2,minmax(0,1fr))_auto] md:items-center">
        <div className="relative">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-muted" aria-hidden />
          <Input aria-label="Search users" placeholder="Search name, username, email, or role" value={search} onChange={e => setSearch(e.target.value)} className="pl-9" />
        </div>
        <Select aria-label="Account type filter" value={typeFilter} onChange={e => setTypeFilter(e.target.value)}>
          <option value="all">All account types</option><option value="individual">Individuals</option><option value="display">Display accounts</option>
        </Select>
        <Select aria-label="Status filter" value={statusFilter} onChange={e => setStatusFilter(e.target.value)}>
          <option value="all">All statuses</option><option value="active">Active</option><option value="disabled">Disabled</option><option value="email-missing">Recovery email missing</option>
        </Select>
        <span className="text-[11px] text-fg-muted">{rows.length} account{rows.length === 1 ? "" : "s"}</span>
      </div>
      {usersQuery.isLoading ? <div className="p-5"><Skeleton className="h-48" /></div> : usersQuery.isError ? (
        <div className="p-5"><Notice tone="danger">{getApiErrorMessage(usersQuery.error, "Unable to load users.")}</Notice></div>
      ) : (
        <Table minWidth={980} compact>
          <thead><tr><Th className="min-w-44">User</Th>{!assignOnly && <><Th>Account</Th><Th>Email / recovery</Th></>}<Th>Roles</Th><Th>Status</Th>{!assignOnly && <><Th>Activity</Th><Th className="text-right">Actions</Th></>}</tr></thead>
          <tbody>
            {rows.map(row => {
              // Only full administrators change accounts holding an elevated role (administrator, user-admin, area moderator).
              const locked = !isAdmin && Boolean(row.protected);
              // Roles this user may not assign stay on the account unchanged and are listed beside the picker.
              const fixed = isAdmin ? [] : row.roles.filter(name => !roles.some(role => role.name === name));
              return (
                <tr key={row.id}>
                  <Td>
                    <p className="font-medium text-fg">{row.full_name || row.username}</p>
                    <p className="text-[11px] text-fg-muted">@{row.username}{row.job_title ? ` · ${row.job_title}` : ""}</p>
                  </Td>
                  {!assignOnly && <><Td>
                    <Select aria-label={`Account type for ${row.username}`} value={row.account_type} disabled={changeType.isPending || locked} className="w-30"
                      onChange={e => changeType.mutate({ username: row.username, account_type: e.target.value })}>
                      <option value="individual">Individual</option><option value="display">Display</option>
                    </Select>
                  </Td>
                  <Td>
                    <p className={row.email ? "text-fg-secondary" : "text-fg-muted"}>{row.email || "No email"}</p>
                    <Badge tone={row.email_status === "verified" ? "success" : "warning"} className="mt-1">{row.email_status.replace(/_/g, " ")}</Badge>
                    {row.pending_email && <p className="mt-1 text-[11px] text-fg-muted">Pending: {row.pending_email}</p>}
                  </Td></>}
                  <Td>
                    <div className="w-52">
                      <SearchableMultiSelect label={`Roles for ${row.username}`} value={row.roles.filter(name => !fixed.includes(name))} disabled={changeRoles.isPending || locked}
                        options={[...new Set([...roles.map(role => role.name), ...row.roles])].filter(name => !fixed.includes(name)).map(name => ({ value: name, label: name }))}
                        placeholder="No roles" onChange={next => changeRoles.mutate({ username: row.username, roles: [...fixed, ...next] })} />
                      {fixed.length > 0 && <p className="mt-1 text-[11px] text-fg-muted">Also: {fixed.join(", ")}</p>}
                    </div>
                  </Td>
                  <Td>
                    <Badge tone={row.is_active ? "success" : "danger"}>{row.is_active ? "Active" : "Disabled"}</Badge>
                    {row.invitation_pending && <p className="mt-1 text-[11px] text-accent-yellow">Invitation pending</p>}
                  </Td>
                  {!assignOnly && <><Td className="text-[11px] whitespace-nowrap">
                    <p><span className="text-fg-muted">Sign-in</span> {when(row.last_login_at)}</p>
                    <p className="mt-0.5"><span className="text-fg-muted">Active</span> {when(row.last_activity_at)}</p>
                  </Td>
                  <Td>
                    <div className="flex justify-end gap-0.5">
                      <Button variant="ghost" size="icon-sm" icon={Pencil} aria-label={`Edit details for ${row.username}`} tooltip="Edit details" onClick={() => setEditing(row)} />
                      {row.is_active ? (
                        <ConfirmButton variant="ghost" size="icon-sm" icon={Power} aria-label={`Disable ${row.username}`} tooltip="Disable account" className="text-accent-yellow"
                          confirmTitle={`Disable @${row.username}?`} confirmDescription="The account can no longer sign in until it is reactivated." confirmLabel="Disable"
                          onConfirm={() => changeStatus.mutate({ username: row.username, is_active: false })} />
                      ) : (
                        <Button variant="ghost" size="icon-sm" icon={Power} aria-label={`Reactivate ${row.username}`} tooltip="Reactivate account" className="text-accent-green"
                          onClick={() => changeStatus.mutate({ username: row.username, is_active: true })} />
                      )}
                      <ConfirmButton variant="ghost" size="icon-sm" icon={LogOut} aria-label={`Revoke sessions for ${row.username}`} tooltip="Revoke sessions"
                        confirmTitle={`Revoke all sessions for @${row.username}?`} confirmDescription="Every signed-in browser for this account is signed out." confirmLabel="Revoke sessions"
                        onConfirm={() => revokeSessions.mutate(row.username)} />
                      {(row.account_type === "display" || isAdmin) && (
                        <Button variant="ghost" size="icon-sm" icon={KeyRound} aria-label={`Reset password for ${row.username}`} tooltip="Administrator password reset" className="text-accent-red"
                          onClick={() => setResetting(row.username)} />
                      )}
                    </div>
                  </Td></>}
                </tr>
              );
            })}
            {rows.length === 0 && <tr><Td colSpan={assignOnly ? 3 : 7} className="py-8 text-center text-fg-muted">No accounts match these filters.</Td></tr>}
          </tbody>
        </Table>
      )}
      <EditDetailsDialog row={editing} onClose={() => setEditing(null)} />
      <ResetPasswordDialog username={resetting} onClose={() => setResetting(null)} />
    </Panel>
  );
}

function EditDetailsDialog({ row, onClose }: { row: UserRecord | null; onClose: () => void }) {
  return (
    <Dialog open={row !== null} onClose={onClose} title={`Edit @${row?.username ?? ""}`} description="Name, title, and contact details shown with this account's entries.">
      {row && <EditDetailsForm key={row.id} row={row} onDone={onClose} />}
    </Dialog>
  );
}

function EditDetailsForm({ row, onDone }: { row: UserRecord; onDone: () => void }) {
  const [draft, setDraft] = useState({ full_name: row.full_name || "", job_title: row.job_title || "", contact_info: row.contact_info || "" });
  const save = useAdminMutation(
    (data: typeof draft & { username: string }) => api.put(`/user-admin/users/${encodeURIComponent(data.username)}/profile`, data),
    "Profile updated", [["admin-users"]], onDone,
  );
  return (
    <form className="grid gap-3" onSubmit={(event: FormEvent) => { event.preventDefault(); save.mutate({ username: row.username, ...draft }); }}>
      <Field label="Full name"><Input maxLength={200} value={draft.full_name} onChange={e => setDraft({ ...draft, full_name: e.target.value })} /></Field>
      <Field label="Job title"><Input maxLength={200} value={draft.job_title} onChange={e => setDraft({ ...draft, job_title: e.target.value })} /></Field>
      <Field label="Contact information"><Input maxLength={500} value={draft.contact_info} onChange={e => setDraft({ ...draft, contact_info: e.target.value })} /></Field>
      <div className="flex justify-end gap-2 border-t border-line pt-3">
        <Button variant="ghost" onClick={onDone}>Cancel</Button>
        <Button type="submit" variant="primary" loading={save.isPending}>Save profile</Button>
      </div>
    </form>
  );
}

function ResetPasswordDialog({ username, onClose }: { username: string | null; onClose: () => void }) {
  return (
    <Dialog open={username !== null} onClose={onClose} title={`Reset password for @${username ?? ""}`}
      description="Sets a new password and signs out every existing session for this account.">
      {username && <ResetPasswordForm key={username} username={username} onDone={onClose} />}
    </Dialog>
  );
}

function ResetPasswordForm({ username, onDone }: { username: string; onDone: () => void }) {
  const [password, setPassword] = useState("");
  const reset = useAdminMutation(
    (data: { username: string; new_password: string }) => api.post(`/user-admin/users/${encodeURIComponent(data.username)}/administrator-reset`, { new_password: data.new_password }),
    "Password reset; prior sessions revoked", [["admin-users"]], onDone,
  );
  return (
    <form className="grid gap-3" onSubmit={(event: FormEvent) => { event.preventDefault(); reset.mutate({ username, new_password: password }); }}>
      <input type="text" name="username" value={username} autoComplete="username" readOnly hidden />
      <Field label="New password" hint="At least 12 characters."><Input required minLength={12} type="password" autoComplete="new-password" autoFocus value={password} onChange={e => setPassword(e.target.value)} /></Field>
      <div className="flex justify-end gap-2 border-t border-line pt-3">
        <Button variant="ghost" onClick={onDone}>Cancel</Button>
        <Button type="submit" variant="danger" icon={KeyRound} loading={reset.isPending}>Reset and revoke sessions</Button>
      </div>
    </form>
  );
}

function Invitations() {
  const invitationsQuery = useQuery({ queryKey: ["admin-invitations"], queryFn: () => api.get<Invitation[]>("/user-admin/invitations").then(r => r.data) });
  const resend = useAdminMutation((id: number) => api.post(`/user-admin/invitations/${id}/resend`), "Invitation email queued again", [["admin-invitations"]]);
  const revoke = useAdminMutation((id: number) => api.delete(`/user-admin/invitations/${id}`), "Invitation revoked", [["admin-invitations"]]);
  const invitations = invitationsQuery.data || [];

  return (
    <Panel flush title="Pending invitations" action={<Badge>{invitations.length}</Badge>}>
      {invitationsQuery.isLoading ? <div className="p-5"><Skeleton className="h-24" /></div> : invitations.length === 0 ? <EmptyState icon={Mail} title="No pending invitations" /> : (
        <Table minWidth={640}>
          <thead><tr><Th>Username</Th><Th>Email</Th><Th>Role</Th><Th>Expires</Th><Th className="text-right">Actions</Th></tr></thead>
          <tbody>
            {invitations.map(invite => (
              <tr key={invite.id}>
                <Td className="font-medium text-fg">{invite.username}</Td><Td>{invite.email}</Td><Td>{invite.role}</Td><Td className="text-[11px]">{when(invite.expires_at)}</Td>
                <Td>
                  <div className="flex justify-end gap-1">
                    <Button size="sm" variant="ghost" icon={Mail} disabled={resend.isPending} onClick={() => resend.mutate(invite.id)}>Resend</Button>
                    <ConfirmButton size="sm" variant="ghost" icon={X} className="text-accent-red" disabled={revoke.isPending} confirmTitle={`Revoke the invitation for ${invite.username}?`}
                      confirmDescription="The registration link stops working." confirmLabel="Revoke" onConfirm={() => revoke.mutate(invite.id)}>Revoke</ConfirmButton>
                  </div>
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </Panel>
  );
}

function SecurityRequests({ user, canReviewRecovery, canApproveEmail }: { user: AdminUser | null; canReviewRecovery: boolean; canApproveEmail: boolean }) {
  const resetQuery = useQuery({ queryKey: ["password-reset-requests"], queryFn: () => api.get<ResetRequest[]>("/user-admin/recovery-requests").then(r => r.data), enabled: canReviewRecovery, refetchInterval: 60000 });
  const emailQuery = useQuery({ queryKey: ["recovery-email-requests"], queryFn: () => api.get<EmailRequest[]>("/user-admin/email-change-requests").then(r => r.data), enabled: canApproveEmail, refetchInterval: 60000 });
  const decideReset = useAdminMutation((data: { id: number; approve: boolean; reason: string }) => api.post(`/user-admin/recovery-requests/${data.id}/decision`, { approve: data.approve, reason: data.reason }), "Password-reset request reviewed", [["password-reset-requests"]]);
  const decideEmail = useAdminMutation((data: { id: number; approve: boolean; reason: string }) => api.post(`/user-admin/email-change-requests/${data.id}/decision`, { approve: data.approve, reason: data.reason }), "Recovery-email request reviewed", [["recovery-email-requests"], ["admin-users"]]);
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const reason = (key: string) => reasons[key] || "";

  return (
    <Panel title={<span className="inline-flex items-center gap-2"><ShieldCheck className="size-4 text-fg-muted" aria-hidden />Account security requests</span>}
      description="A denial needs a reason. Nobody can review their own request.">
      <div className="grid gap-6">
        {canReviewRecovery && (
          <RequestList title="Password-reset requests" empty="No pending password-reset requests." loading={resetQuery.isLoading}>
            {(resetQuery.data || []).map(request => {
              const own = request.user_id === user?.id;
              const noEmail = !request.email_verified || request.account_type === "display";
              const key = `reset-${request.id}`;
              return (
                <RequestRow key={request.id} name={request.full_name || request.username}
                  detail={`@${request.username} · ${request.account_type} · ${request.email_verified ? request.email : "no approved email"}`}
                  warnings={[own && "Another user administrator must review your own request.", noEmail && "No reset email is available; use an administrator password reset."]}
                  reason={reason(key)} onReason={value => setReasons({ ...reasons, [key]: value })}
                  approveDisabled={own || noEmail} denyDisabled={own || !reason(key).trim()} pending={decideReset.isPending}
                  onApprove={() => decideReset.mutate({ id: request.id, approve: true, reason: reason(key) })}
                  onDeny={() => decideReset.mutate({ id: request.id, approve: false, reason: reason(key) })} />
              );
            })}
          </RequestList>
        )}
        {canApproveEmail && (
          <RequestList title="Recovery-email changes" empty="No pending recovery-email requests." loading={emailQuery.isLoading}>
            {(emailQuery.data || []).map(request => {
              const own = request.user_id === user?.id;
              const key = `email-${request.id}`;
              return (
                <RequestRow key={request.id} name={request.full_name || request.username}
                  detail={`@${request.username} · current: ${request.current_email || "none"} · requested: ${request.requested_email}`}
                  warnings={[own && "Another user administrator must approve your own request."]}
                  reason={reason(key)} onReason={value => setReasons({ ...reasons, [key]: value })}
                  approveDisabled={own} denyDisabled={own || !reason(key).trim()} pending={decideEmail.isPending}
                  onApprove={() => decideEmail.mutate({ id: request.id, approve: true, reason: reason(key) })}
                  onDeny={() => decideEmail.mutate({ id: request.id, approve: false, reason: reason(key) })} />
              );
            })}
          </RequestList>
        )}
      </div>
    </Panel>
  );
}

function RequestList({ title, empty, loading, children }: { title: string; empty: string; loading: boolean; children: ReactNode[] }) {
  return (
    <div>
      <h3 className="mb-2 text-xs font-semibold tracking-[.1em] text-fg-muted uppercase">{title}</h3>
      {loading ? <Skeleton className="h-16" /> : children.length === 0 ? <p className="text-xs text-fg-muted">{empty}</p> : <div className="divide-y divide-line border-y border-line">{children}</div>}
    </div>
  );
}

function RequestRow({ name, detail, warnings, reason, onReason, approveDisabled, denyDisabled, pending, onApprove, onDeny }: {
  name: string; detail: string; warnings: (string | false)[]; reason: string; onReason: (value: string) => void;
  approveDisabled: boolean; denyDisabled: boolean; pending: boolean; onApprove: () => void; onDeny: () => void;
}) {
  return (
    <div className="grid gap-3 py-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] lg:items-center">
      <div className="min-w-0">
        <p className="text-[13px] font-medium text-fg">{name}</p>
        <p className="truncate text-[11px] text-fg-muted">{detail}</p>
        {warnings.filter(Boolean).map(warning => <p key={String(warning)} className="mt-0.5 text-[11px] text-accent-yellow">{warning}</p>)}
      </div>
      <Input aria-label={`Denial reason for ${name}`} placeholder="Denial reason (required to deny)" value={reason} onChange={e => onReason(e.target.value)} />
      <div className="flex gap-2">
        <Button size="sm" variant="primary" icon={Check} disabled={approveDisabled || pending} onClick={onApprove}>Approve</Button>
        <Button size="sm" variant="danger" icon={X} disabled={denyDisabled || pending} onClick={onDeny}>Deny</Button>
      </div>
    </div>
  );
}
