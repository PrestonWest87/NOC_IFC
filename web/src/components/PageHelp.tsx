import { useMemo, useState } from "react";
import { CircleHelp } from "lucide-react";
import { useLocation } from "react-router-dom";
import { useAuth } from "../utils/AuthContext";
import { resolvePageHelp } from "../utils/pageHelp";
import { Button } from "./ui/Button";
import { Dialog } from "./ui/Dialog";

/** Opens help for the current screen and lists only the page parts this user can open. */
export function PageHelp({ pageTitle, helpPath }: { pageTitle?: string; helpPath?: string }) {
  const location = useLocation();
  const { user } = useAuth();
  const pathname = helpPath ?? location.pathname;
  const help = useMemo(
    () => resolvePageHelp(pathname, user, pageTitle),
    [pageTitle, pathname, user],
  );
  const [open, setOpen] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selectedTopic = selectedId === null ? undefined : help.topics.find(topic => topic.id === selectedId);
  const isOverview = !selectedTopic;

  const openHelp = () => {
    const activeTab = new URLSearchParams(location.search).get("tab");
    const matchingTopic = help.topics.find(topic => topic.tabId === activeTab);
    setSelectedId(matchingTopic?.id ?? null);
    setOpen(true);
  };

  return (
    <>
      <Button
        variant="ghost"
        size="icon-sm"
        icon={CircleHelp}
        aria-label="Open page help"
        tooltip="Read help for this screen."
        onClick={openHelp}
      />
      <Dialog
        open={open}
        onClose={() => setOpen(false)}
        size="lg"
        title={`${help.title} help`}
        description="Choose a topic to see what it does and what it does not do. Topics match your current access."
      >
        <div className="grid gap-5 md:grid-cols-[minmax(12rem,.7fr)_minmax(0,1.5fr)]">
          <nav aria-label="Page help topics" className="grid content-start gap-1">
            <Button
              variant={isOverview ? "secondary" : "ghost"}
              size="sm"
              className="w-full justify-start whitespace-normal text-left"
              aria-pressed={isOverview}
              onClick={() => setSelectedId(null)}
            >
              Page overview
            </Button>
            {help.topics.map(topic => (
              <Button
                key={topic.id}
                variant={selectedTopic?.id === topic.id ? "secondary" : "ghost"}
                size="sm"
                className="w-full justify-start whitespace-normal text-left"
                aria-pressed={selectedTopic?.id === topic.id}
                onClick={() => setSelectedId(topic.id)}
              >
                {topic.title}
              </Button>
            ))}
          </nav>
          <article aria-live="polite" className="min-w-0 border-t border-line pt-4 md:border-t-0 md:border-l md:pt-0 md:pl-5">
            <h2 className="text-sm font-semibold text-fg">{selectedTopic?.title ?? "Page overview"}</h2>
            <section className="mt-4">
              <h3 className="text-[11px] font-semibold text-fg-secondary">What it does</h3>
              <p className="mt-1 text-xs leading-5 text-fg-muted">{selectedTopic?.whatItDoes ?? help.whatItDoes}</p>
            </section>
            <section className="mt-4 border-t border-line pt-4">
              <h3 className="text-[11px] font-semibold text-fg-secondary">What it does not do</h3>
              <p className="mt-1 text-xs leading-5 text-fg-muted">{selectedTopic?.whatItDoesNot ?? help.whatItDoesNot}</p>
            </section>
          </article>
        </div>
      </Dialog>
    </>
  );
}
