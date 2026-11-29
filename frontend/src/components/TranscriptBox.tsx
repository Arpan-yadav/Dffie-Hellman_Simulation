import { useState } from 'react';

interface TranscriptBoxProps {
  title: string;
  lines: string[];
  defaultOpen?: boolean;
}

export function TranscriptBox({ title, lines, defaultOpen = true }: TranscriptBoxProps) {
  const [open, setOpen] = useState(defaultOpen);

  return (
    <div className="rounded-xl border border-outline bg-surface-container-low overflow-hidden">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className="w-full px-5 py-3.5 flex items-center justify-between text-left bg-surface-container hover:bg-surface-container-high transition-colors"
      >
        <div className="flex items-center gap-2.5">
          <span className="material-symbols-outlined text-[18px] text-indigo-accent">terminal</span>
          <span className="text-sm font-semibold text-on-surface">{title}</span>
          <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-surface-container-low border border-outline text-text-secondary">
            {lines.length} steps
          </span>
        </div>
        <span className="material-symbols-outlined text-[20px] text-text-secondary">
          {open ? 'expand_less' : 'expand_more'}
        </span>
      </button>

      {open && (
        <div className="p-4 font-mono text-xs leading-relaxed text-on-surface-container-low space-y-1.5 max-h-80 overflow-y-auto">
          {lines.map((line, idx) => (
            <div key={idx} className="flex gap-3">
              <span className="text-text-muted select-none w-6 text-right shrink-0">
                {String(idx + 1).padStart(2, '0')}
              </span>
              <span className="break-all">{line}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
