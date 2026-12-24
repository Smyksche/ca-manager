import { useEffect, useState, type ReactNode } from "react";
import { NavLink, Outlet, useLocation } from "react-router";
import { useAuth } from "../auth";
import { roleLabel } from "../api";
import { useTheme, type ThemePref } from "../theme";
import { cx } from "./ui";

export function Icon({ d, className }: { d: string; className?: string }) {
  return (
    <svg className={cx("shrink-0", className ?? "size-4")} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth={1.4} aria-hidden="true">
      <path strokeLinecap="round" strokeLinejoin="round" d={d} />
    </svg>
  );
}

export const icons = {
  home: "M2.5 6.75 8 2.5l5.5 4.25v6.25a.75.75 0 0 1-.75.75H10V10H6v3.75H3.25a.75.75 0 0 1-.75-.75Z",
  shield: "M8 1.75 13 3.5v4.1c0 3.1-2.1 5.6-5 6.65-2.9-1.05-5-3.55-5-6.65V3.5Z",
  users: "M5.75 7a2.25 2.25 0 1 0 0-4.5 2.25 2.25 0 0 0 0 4.5ZM1.75 13.25c.4-2.1 2-3.5 4-3.5s3.6 1.4 4 3.5M10.5 2.6a2.25 2.25 0 0 1 0 4.3M12 9.9c1.2.5 2 1.7 2.25 3.35",
  log: "M4.25 1.75h5l3 3v8.75a.75.75 0 0 1-.75.75h-7.25a.75.75 0 0 1-.75-.75v-11a.75.75 0 0 1 .75-.75ZM9 1.75V5h3.25M5.75 8.25h4.5M5.75 11h4.5",
  user: "M8 7.5a2.75 2.75 0 1 0 0-5.5 2.75 2.75 0 0 0 0 5.5ZM2.75 14c.5-2.6 2.6-4.25 5.25-4.25s4.75 1.65 5.25 4.25",
  logout: "M6 13.75H3.25a.75.75 0 0 1-.75-.75V3a.75.75 0 0 1 .75-.75H6M10.5 11l3-3-3-3M13.5 8H6",
  menu: "M2.5 4.5h11M2.5 8h11M2.5 11.5h11",
  close: "m4 4 8 8M12 4l-8 8",
  sun: "M8 10.75a2.75 2.75 0 1 0 0-5.5 2.75 2.75 0 0 0 0 5.5ZM8 1v1.25M8 13.75V15M1 8h1.25M13.75 8H15M3.05 3.05l.9.9M12.05 12.05l.9.9M3.05 12.95l.9-.9M12.05 3.95l.9-.9",
  moon: "M13.5 9.6A5.75 5.75 0 0 1 6.4 2.5a5.75 5.75 0 1 0 7.1 7.1Z",
  key: "M10.25 9.5a3.75 3.75 0 1 0-3.6-2.7L1.75 11.7v2.55h2.5v-1.5h1.5v-1.5h1.5l.95-.95a3.7 3.7 0 0 0 2.05.2ZM11 5.25h.01",
  server: "M3 2.5h10a.75.75 0 0 1 .75.75v3a.75.75 0 0 1-.75.75H3a.75.75 0 0 1-.75-.75v-3A.75.75 0 0 1 3 2.5ZM3 9h10a.75.75 0 0 1 .75.75v3a.75.75 0 0 1-.75.75H3a.75.75 0 0 1-.75-.75v-3A.75.75 0 0 1 3 9ZM4.75 4.75h.01M4.75 11.25h.01",
  terminal: "M2.25 2.75h11.5a.75.75 0 0 1 .75.75v9a.75.75 0 0 1-.75.75H2.25a.75.75 0 0 1-.75-.75v-9a.75.75 0 0 1 .75-.75ZM4.5 6l2 2-2 2M8.25 10.25h3",
  monitor: "M2.25 3h11.5a.75.75 0 0 1 .75.75v7a.75.75 0 0 1-.75.75H2.25a.75.75 0 0 1-.75-.75v-7A.75.75 0 0 1 2.25 3ZM5.5 14h5M8 11.5V14",
};

/** Product mark: shield in the text color, follows light/dark mode. */
export function Logo({ compact }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5">
      <svg className="size-6 text-fg" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} aria-hidden="true">
        <path d="M12 2.75 19.25 5.3v5.85c0 4.5-3 7.95-7.25 9.85-4.25-1.9-7.25-5.35-7.25-9.85V5.3Z" strokeLinejoin="round" />
      </svg>
      {!compact && <span className="text-sm font-semibold tracking-tight text-fg">CA Manager</span>}
    </div>
  );
}

function NavItem({ to, icon, children, end }: { to: string; icon: string; children: ReactNode; end?: boolean }) {
  return (
    <NavLink
      to={to}
      end={end}
      className={({ isActive }) =>
        cx(
          "group flex h-8 items-center gap-2.5 rounded-md px-2 text-[13px] transition-colors",
          isActive ? "bg-muted/70 font-medium text-fg" : "text-fg-muted hover:bg-subtle hover:text-fg",
        )
      }
    >
      <Icon d={icon} />
      {children}
    </NavLink>
  );
}

function ThemeSwitch() {
  const [pref, setPref] = useTheme();
  const options: [ThemePref, string, string][] = [
    ["system", icons.monitor, "System"],
    ["light", icons.sun, "Light"],
    ["dark", icons.moon, "Dark"],
  ];
  return (
    <div role="radiogroup" aria-label="Appearance" className="flex rounded-md border border-line bg-surface p-0.5">
      {options.map(([value, icon, label]) => (
        <button
          key={value}
          type="button"
          role="radio"
          aria-checked={pref === value}
          aria-label={label}
          title={label}
          onClick={() => setPref(value)}
          className={cx(
            "grid h-6 flex-1 place-items-center rounded-[5px] transition-colors",
            pref === value ? "bg-muted text-fg" : "text-fg-subtle hover:text-fg",
          )}
        >
          <Icon d={icon} className="size-3.5" />
        </button>
      ))}
    </div>
  );
}

function initials(name: string): string {
  return name.slice(0, 2).toUpperCase();
}

export default function Layout() {
  const { user, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const location = useLocation();
  useEffect(() => setOpen(false), [location.pathname]);
  if (!user) return null;
  const isAdmin = user.role === "admin";

  const sidebar = (
    <nav className="flex h-full flex-col border-r border-line bg-canvas" aria-label="Main navigation">
      <div className="flex h-14 items-center px-4">
        <Logo />
      </div>
      <div className="flex flex-1 flex-col gap-0.5 overflow-y-auto px-2.5 py-2">
        {user.role !== "user" && (
          <>
            <NavItem to="/" icon={icons.home} end>
              Overview
            </NavItem>
            <NavItem to="/cas" icon={icons.shield}>
              Certificate authorities
            </NavItem>
          </>
        )}
        {(user.role === "user" || user.source?.type === "oidc") && (
          <NavItem to="/ssh" icon={icons.terminal}>
            My SSH access
          </NavItem>
        )}
        {isAdmin && (
          <>
            <div className="mt-5 mb-1 px-2 text-[11px] font-medium tracking-wide text-fg-subtle uppercase">Administration</div>
            <NavItem to="/nodes" icon={icons.server}>
              CA servers
            </NavItem>
            <NavItem to="/users" icon={icons.users}>
              Users
            </NavItem>
            <NavItem to="/idps" icon={icons.key}>
              Identity providers
            </NavItem>
            <NavItem to="/audit" icon={icons.log}>
              Audit log
            </NavItem>
          </>
        )}
      </div>
      <div className="space-y-3 border-t border-line p-2.5">
        <ThemeSwitch />
        <div className="flex items-center gap-1">
          <NavLink
            to="/account"
            className={({ isActive }) =>
              cx("flex min-w-0 flex-1 items-center gap-2.5 rounded-md p-1.5 transition-colors hover:bg-subtle", isActive && "bg-muted/70")
            }
          >
            <span className="grid size-7 shrink-0 place-items-center rounded-full border border-line bg-subtle text-[11px] font-semibold text-fg-muted">
              {initials(user.username)}
            </span>
            <span className="min-w-0 leading-tight">
              <span className="block truncate text-[13px] font-medium text-fg">{user.username}</span>
              <span className="block truncate text-xs text-fg-subtle">{user.role === "viewer" ? "Viewer · read-only" : roleLabel[user.role]}</span>
            </span>
          </NavLink>
          <button
            type="button"
            onClick={() => void logout()}
            title="Sign out"
            aria-label="Sign out"
            className="grid size-8 shrink-0 place-items-center rounded-md text-fg-subtle hover:bg-subtle hover:text-fg"
          >
            <Icon d={icons.logout} />
          </button>
        </div>
      </div>
    </nav>
  );

  return (
    <div className="min-h-dvh">
      <aside className="fixed inset-y-0 left-0 z-20 hidden w-60 lg:block">{sidebar}</aside>

      <header className="sticky top-0 z-20 flex h-14 items-center justify-between border-b border-line bg-canvas/90 px-4 backdrop-blur lg:hidden">
        <Logo />
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="grid size-8 place-items-center rounded-md text-fg-muted hover:bg-subtle hover:text-fg"
          aria-label="Open menu"
        >
          <Icon d={icons.menu} />
        </button>
      </header>
      {open && (
        <div className="fixed inset-0 z-30 lg:hidden">
          <div className="absolute inset-0 bg-zinc-950/40" onClick={() => setOpen(false)} />
          <aside className="absolute inset-y-0 left-0 w-72 max-w-[85vw] shadow-xl">{sidebar}</aside>
        </div>
      )}

      <main className="lg:pl-60">
        <div className="mx-auto max-w-[72rem] px-4 py-6 sm:px-6 lg:px-10 lg:py-8">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
