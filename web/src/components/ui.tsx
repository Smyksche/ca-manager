import {
  useEffect,
  useId,
  useRef,
  type ButtonHTMLAttributes,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";
import { Link } from "react-router";

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(" ");
}

/* ------------------------------------------------------------------ Buttons */

type ButtonVariant = "primary" | "secondary" | "danger" | "danger-subtle" | "ghost";

const buttonStyles: Record<ButtonVariant, string> = {
  primary: "bg-primary text-on-primary hover:bg-primary-hover",
  secondary: "border border-line-strong bg-surface text-fg shadow-xs hover:bg-subtle",
  danger: "bg-danger text-white hover:bg-danger-hover dark:text-zinc-950",
  "danger-subtle": "border border-line-strong bg-surface text-danger shadow-xs hover:border-danger-line hover:bg-danger-soft",
  ghost: "text-fg-muted hover:bg-subtle hover:text-fg",
};

/** Button classes, e.g. for download links styled as buttons. */
export function buttonClass(variant: ButtonVariant = "secondary", size: "sm" | "md" = "md", className?: string): string {
  return cx(
    "inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap transition-colors select-none",
    "disabled:pointer-events-none disabled:opacity-50",
    size === "sm" ? "h-7 px-2.5 text-xs" : "h-8 px-3 text-[13px]",
    buttonStyles[variant],
    className,
  );
}

export function Button({
  variant = "primary",
  size = "md",
  loading,
  className,
  children,
  disabled,
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: ButtonVariant; size?: "sm" | "md"; loading?: boolean }) {
  return (
    <button
      {...rest}
      disabled={disabled || loading}
      className={buttonClass(variant, size, className)}
    >
      {loading && <Spinner className="size-3.5" />}
      {children}
    </button>
  );
}

export function Spinner({ className }: { className?: string }) {
  return (
    <svg className={cx("animate-spin", className ?? "size-5")} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="9.5" stroke="currentColor" strokeOpacity="0.2" strokeWidth="2.5" />
      <path d="M21.5 12A9.5 9.5 0 0 0 12 2.5" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
    </svg>
  );
}

/** Centered loading indicator for cards and sections. */
export function Loading({ className }: { className?: string }) {
  return (
    <div className={cx("flex justify-center p-10 text-fg-subtle", className)}>
      <Spinner className="size-5" />
    </div>
  );
}

/* ------------------------------------------------------------------- Form */

export const inputClass =
  "block w-full rounded-md border border-line-strong bg-surface px-2.5 py-1.5 text-sm text-fg shadow-xs placeholder:text-fg-subtle " +
  "focus:border-fg-subtle focus:ring-3 focus:ring-ring/25 focus:outline-none " +
  "disabled:cursor-not-allowed disabled:bg-subtle disabled:text-fg-subtle";

export function Field({
  label,
  hint,
  children,
  htmlFor,
}: {
  label: string;
  hint?: ReactNode;
  children: ReactNode;
  htmlFor: string;
}) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={htmlFor} className="block text-[13px] font-medium text-fg">
        {label}
      </label>
      {children}
      {hint && <p className="text-xs text-fg-subtle">{hint}</p>}
    </div>
  );
}

export function TextInput({
  label,
  hint,
  ...rest
}: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: ReactNode }) {
  const id = useId();
  return (
    <Field label={label} hint={hint} htmlFor={rest.id ?? id}>
      <input id={rest.id ?? id} {...rest} className={cx(inputClass, "h-8", rest.className)} />
    </Field>
  );
}

const selectArrow =
  "appearance-none bg-[url(\"data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16' fill='none' stroke='%2371717a' stroke-width='1.5'%3E%3Cpath d='m4.5 6.5 3.5 3.5 3.5-3.5'/%3E%3C/svg%3E\")] bg-[length:16px] bg-[position:right_0.5rem_center] bg-no-repeat";

export function Select({
  label,
  hint,
  children,
  ...rest
}: SelectHTMLAttributes<HTMLSelectElement> & { label?: string; hint?: ReactNode; children: ReactNode }) {
  const id = useId();
  const el = (
    <select id={rest.id ?? id} {...rest} className={cx(inputClass, selectArrow, "h-8 pr-8", rest.className)}>
      {children}
    </select>
  );
  if (!label) return el;
  return (
    <Field label={label} hint={hint} htmlFor={rest.id ?? id}>
      {el}
    </Field>
  );
}

export function TextArea({
  label,
  hint,
  ...rest
}: TextareaHTMLAttributes<HTMLTextAreaElement> & { label: string; hint?: ReactNode }) {
  const id = useId();
  return (
    <Field label={label} hint={hint} htmlFor={rest.id ?? id}>
      <textarea id={rest.id ?? id} {...rest} className={cx(inputClass, "font-mono text-xs leading-relaxed", rest.className)} />
    </Field>
  );
}

export function Checkbox({
  label,
  description,
  ...rest
}: InputHTMLAttributes<HTMLInputElement> & { label: string; description?: ReactNode }) {
  const id = useId();
  return (
    <div className="flex gap-2.5">
      <input
        id={rest.id ?? id}
        type="checkbox"
        {...rest}
        className="mt-0.5 size-4 shrink-0 rounded border-line-strong accent-primary disabled:opacity-50"
      />
      <label htmlFor={rest.id ?? id} className="text-sm leading-5">
        <span className="font-medium text-fg">{label}</span>
        {description && <span className="block text-[13px] text-fg-subtle">{description}</span>}
      </label>
    </div>
  );
}

/** Form section: title and description on the left, fields on the right. */
export function Section({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  return (
    <div className="grid gap-x-10 gap-y-4 border-b border-line py-6 first:pt-0 last:border-b-0 last:pb-0 md:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
      <div>
        <h2 className="text-sm font-semibold text-fg">{title}</h2>
        {description && <p className="mt-1 text-[13px] leading-relaxed text-fg-subtle">{description}</p>}
      </div>
      <div className="min-w-0 space-y-4">{children}</div>
    </div>
  );
}

/* -------------------------------------------------------------- Containers */

export function Card({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx("rounded-lg border border-line bg-surface", className)}>{children}</div>;
}

/** Card header with title, optional description and actions. */
export function CardHeader({
  title,
  description,
  actions,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-line px-4 py-3">
      <div className="min-w-0">
        <h2 className="text-sm font-semibold text-fg">{title}</h2>
        {description && <p className="mt-0.5 text-[13px] text-fg-subtle">{description}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </div>
  );
}

export function PageHeader({
  title,
  description,
  actions,
  back,
  meta,
}: {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  /** Breadcrumb link to the parent page. */
  back?: { to: string; label: string };
  /** Additional information below the title, e.g. status. */
  meta?: ReactNode;
}) {
  return (
    <div className="mb-6">
      {back && (
        <Link to={back.to} className="mb-3 inline-flex items-center gap-1 text-[13px] text-fg-subtle hover:text-fg">
          <svg className="size-3.5" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
            <path d="M10 12.5 5.5 8 10 3.5" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          {back.label}
        </Link>
      )}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="min-w-0">
          <h1 className="text-xl font-semibold tracking-tight text-fg">{title}</h1>
          {description && <p className="mt-1 text-[13px] text-fg-subtle">{description}</p>}
          {meta && <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px] text-fg-subtle">{meta}</div>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </div>
  );
}

/** Tab navigation with underline. */
export function Tabs<T extends string>({
  value,
  onChange,
  items,
  className,
}: {
  value: T;
  onChange: (v: T) => void;
  items: readonly (readonly [T, ReactNode])[];
  className?: string;
}) {
  return (
    <div className={cx("mb-6 border-b border-line", className)}>
      <nav className="-mb-px flex gap-5 overflow-x-auto" aria-label="Tabs">
        {items.map(([key, label]) => (
          <button
            key={key}
            type="button"
            aria-current={value === key ? "page" : undefined}
            onClick={() => onChange(key)}
            className={cx(
              "border-b-2 py-2.5 text-[13px] font-medium whitespace-nowrap transition-colors",
              value === key ? "border-fg text-fg" : "border-transparent text-fg-subtle hover:border-line-strong hover:text-fg",
            )}
          >
            {label}
          </button>
        ))}
      </nav>
    </div>
  );
}

/** Switch between a few equivalent views. */
export function Segmented<T extends string>({
  value,
  onChange,
  items,
  label,
}: {
  value: T;
  onChange: (v: T) => void;
  items: readonly (readonly [T, ReactNode])[];
  label?: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-md border border-line bg-subtle p-0.5">
      {items.map(([key, text]) => (
        <button
          key={key}
          type="button"
          role="radio"
          aria-checked={value === key}
          onClick={() => onChange(key)}
          className={cx(
            "h-7 rounded-[5px] px-3 text-[13px] font-medium whitespace-nowrap transition-colors",
            value === key ? "bg-surface text-fg shadow-xs ring-1 ring-line" : "text-fg-subtle hover:text-fg",
          )}
        >
          {text}
        </button>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ Tables */

export const table = {
  wrap: "relative overflow-x-auto",
  table: "min-w-full text-sm",
  thead: "border-b border-line bg-subtle/50 text-left",
  th: "px-4 py-2 text-xs font-medium whitespace-nowrap text-fg-subtle",
  tbody: "divide-y divide-line",
  tr: "transition-colors hover:bg-subtle/40",
  td: "px-4 py-2.5 align-middle",
};

/** Definition list (label | value) in cards. */
export function DescList({ children, className }: { children: ReactNode; className?: string }) {
  return <dl className={cx("divide-y divide-line", className)}>{children}</dl>;
}

export function DescItem({ label, children }: { label: ReactNode; children: ReactNode }) {
  return (
    <div className="grid gap-1 px-4 py-2.5 sm:grid-cols-[11rem_minmax(0,1fr)] sm:gap-4">
      <dt className="text-[13px] text-fg-subtle">{label}</dt>
      <dd className="min-w-0 text-sm text-fg">{children}</dd>
    </div>
  );
}

/* ---------------------------------------------------------- Status display */

type BadgeTone = "gray" | "green" | "red" | "indigo" | "amber";

const dotTones: Record<BadgeTone, string> = {
  gray: "bg-fg-subtle/60",
  green: "bg-success",
  red: "bg-danger",
  indigo: "bg-fg",
  amber: "bg-warning",
};

/** Subtle label; color only as a dot so that the interface stays calm. */
export function Badge({ tone = "gray", dot, children }: { tone?: BadgeTone; dot?: boolean; children: ReactNode }) {
  const showDot = dot ?? tone !== "gray";
  return (
    <span
      className={cx(
        "inline-flex h-5 items-center gap-1.5 rounded-md border border-line bg-surface px-1.5 text-xs font-medium whitespace-nowrap",
        tone === "red" ? "text-danger" : "text-fg-muted",
      )}
    >
      {showDot && <span className={cx("size-1.5 shrink-0 rounded-full", dotTones[tone])} aria-hidden="true" />}
      {children}
    </span>
  );
}

const alertIcons = {
  error: "M8 5v3.5M8 11h.01M14.5 8a6.5 6.5 0 1 1-13 0 6.5 6.5 0 0 1 13 0Z",
  success: "m5.5 8.25 1.75 1.75 3.25-4M14.5 8a6.5 6.5 0 1 1-13 0 6.5 6.5 0 0 1 13 0Z",
  info: "M8 7.25V11M8 5h.01M14.5 8a6.5 6.5 0 1 1-13 0 6.5 6.5 0 0 1 13 0Z",
  warning: "M8 6v3M8 11.25h.01M6.9 2.6 1.6 11.8A1.25 1.25 0 0 0 2.7 13.7h10.6a1.25 1.25 0 0 0 1.1-1.9L9.1 2.6a1.25 1.25 0 0 0-2.2 0Z",
};

export function Alert({ tone = "error", children }: { tone?: "error" | "success" | "info" | "warning"; children: ReactNode }) {
  const styles = {
    error: "border-danger-line bg-danger-soft text-fg [--icon:var(--danger)]",
    success: "border-success-line bg-success-soft text-fg [--icon:var(--success)]",
    warning: "border-warning-line bg-warning-soft text-fg [--icon:var(--warning)]",
    info: "border-line bg-subtle text-fg [--icon:var(--fg-subtle)]",
  }[tone];
  return (
    <div role={tone === "error" ? "alert" : "status"} className={cx("flex gap-2.5 rounded-md border px-3 py-2.5 text-[13px] leading-5", styles)}>
      <svg className="mt-0.5 size-4 shrink-0 text-(--icon)" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
        <path d={alertIcons[tone]} strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}

/* ----------------------------------------------------------------- Dialogs */

export function Modal({
  open,
  title,
  onClose,
  children,
  footer,
  wide,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      onClose={onClose}
      onCancel={(e) => {
        e.preventDefault();
        onClose();
      }}
      className={cx(
        wide ? "w-[min(52rem,calc(100vw-2rem))]" : "w-[min(30rem,calc(100vw-2rem))]",
        "m-auto max-h-[calc(100dvh-2rem)] rounded-xl border border-line bg-surface p-0 text-fg shadow-2xl shadow-black/20",
      )}
    >
      {open && (
        <div className="flex max-h-[calc(100dvh-2rem)] flex-col">
          <div className="flex items-center justify-between gap-4 px-5 pt-4 pb-3">
            <h2 id={titleId} className="text-[15px] font-semibold text-fg">
              {title}
            </h2>
            <button
              type="button"
              onClick={onClose}
              aria-label="Close"
              className="-mr-1.5 rounded-md p-1 text-fg-subtle hover:bg-subtle hover:text-fg"
            >
              <svg className="size-4" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true">
                <path d="m4 4 8 8M12 4l-8 8" strokeLinecap="round" />
              </svg>
            </button>
          </div>
          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 pb-5 text-sm text-fg-muted">{children}</div>
          {footer && <div className="flex justify-end gap-2 rounded-b-xl border-t border-line bg-subtle/50 px-5 py-3">{footer}</div>}
        </div>
      )}
    </dialog>
  );
}

export function EmptyState({ title, children, icon }: { title: string; children?: ReactNode; icon?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
      {icon && <div className="mb-3 text-fg-subtle">{icon}</div>}
      <h3 className="text-sm font-medium text-fg">{title}</h3>
      {children && <div className="mt-1 max-w-md text-[13px] text-fg-subtle">{children}</div>}
    </div>
  );
}

/** Text link in running text. */
export const linkClass = "font-medium text-fg underline decoration-line-strong underline-offset-4 hover:decoration-fg";
