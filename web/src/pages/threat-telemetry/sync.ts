import { useEffect, useState } from "react";
import { useMutation, useQueryClient, type QueryKey } from "@tanstack/react-query";
import api, { getApiErrorMessage } from "../../utils/api";
import { toast } from "../../utils/toast";

const COOLDOWN_MS = 60_000;

/**
 * Manual source sync (`Action: Manually Sync Data`). The endpoints answer 200 with `status: "error"` on failure,
 * so the body decides success. A successful sync refreshes `refresh` and starts a 60 s cooldown.
 */
export function useSourceSync(endpoint: string, label: string, refresh: QueryKey[]) {
  const queryClient = useQueryClient();
  const [coolingDown, setCoolingDown] = useState(false);
  useEffect(() => {
    if (!coolingDown) return;
    const timer = setTimeout(() => setCoolingDown(false), COOLDOWN_MS);
    return () => clearTimeout(timer);
  }, [coolingDown]);

  const sync = useMutation({
    mutationFn: () => api.post<{ status?: string; message?: string }>(endpoint).then(r => r.data),
    onSuccess: data => {
      if (data.status === "error") {
        toast({ tone: "danger", title: `${label} failed`, message: data.message });
        return;
      }
      refresh.forEach(queryKey => queryClient.invalidateQueries({ queryKey }));
      setCoolingDown(true);
      toast({ tone: "success", title: data.message || `${label} complete` });
    },
    onError: error => toast({ tone: "danger", title: `${label} failed`, message: getApiErrorMessage(error) }),
  });
  return { run: () => sync.mutate(), pending: sync.isPending, coolingDown };
}
