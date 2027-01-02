import type { KeyboardEvent } from "react";

export interface TabDef { id: string; label: string }

export function Tabs({ tabs, active, onChange, idPrefix }: { tabs: TabDef[]; active: string; onChange: (id: string) => void; idPrefix: string }) {
  const onKeyDown = (e: KeyboardEvent<HTMLButtonElement>, i: number) => {
    let n = i;
    if (e.key === "ArrowRight") n = (i + 1) % tabs.length;
    else if (e.key === "ArrowLeft") n = (i - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") n = 0;
    else if (e.key === "End") n = tabs.length - 1;
    else return;
    e.preventDefault();
    const next = tabs[n];
    if (!next) return;
    onChange(next.id);
    document.getElementById(`${idPrefix}-tab-${next.id}`)?.focus();
  };
  return (
    <div role="tablist" aria-label="Analysis sections" className="tabs">
      {tabs.map((t, i) => (
        <button
          key={t.id} id={`${idPrefix}-tab-${t.id}`} type="button" role="tab" aria-selected={t.id === active}
          aria-controls={`${idPrefix}-panel-${t.id}`} tabIndex={t.id === active ? 0 : -1}
          className={t.id === active ? "tab active" : "tab"} onClick={() => onChange(t.id)}
          onKeyDown={(e: KeyboardEvent<HTMLButtonElement>) => onKeyDown(e, i)}
        >
          {t.label}
        </button>
      ))}
    </div>
  );
}
