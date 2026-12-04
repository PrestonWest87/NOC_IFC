import { useRef, useState, type ChangeEvent } from "react";
import { Upload } from "lucide-react";
import { Button } from "../../components/ui/Button";
import { Select } from "../../components/ui/Form";

export type CsvImportMode = "merge" | "replace";

const MAX_CSV_BYTES = 1_000_000;

/** Import-mode select plus an "Import CSV" button that reads a file of at most 1 MB and hands its text to `onImport`. */
export function CsvImportControl({ label, pending, onImport, onError }: {
  /** Accessible name of what is imported, e.g. "Fiber contacts". */
  label: string;
  pending: boolean;
  onImport: (csvText: string, mode: CsvImportMode) => void;
  onError: (message: string) => void;
}) {
  const [mode, setMode] = useState<CsvImportMode>("merge");
  const inputRef = useRef<HTMLInputElement>(null);

  const readFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const input = event.currentTarget;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    if (file.size > MAX_CSV_BYTES) {
      onError("CSV files must be no more than 1 MB.");
      return;
    }
    try {
      onImport(await file.text(), mode);
    } catch {
      onError("The selected CSV file could not be read.");
    }
  };

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Select aria-label={`${label} import mode`} value={mode} onChange={event => setMode(event.target.value as CsvImportMode)} disabled={pending} className="w-56">
        <option value="merge">Merge / update matches</option>
        <option value="replace">Replace all rows</option>
      </Select>
      <Button size="sm" icon={Upload} disabled={pending} onClick={() => inputRef.current?.click()} className="h-9">Import CSV</Button>
      <input ref={inputRef} type="file" accept=".csv,text/csv" aria-label={`Import ${label} CSV`} onChange={event => { void readFile(event); }} hidden />
    </div>
  );
}
