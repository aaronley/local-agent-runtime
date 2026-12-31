import { useEffect, useRef, useState } from "react";
import { desktopApi } from "../../lib/desktop-api";
import type { CloudflareConnectionStatus, TunnelConnection } from "../../models/connections-tools";
import { isGeminiProfile, selectActiveGeminiProfileId } from "./gemini-status";

export interface ActiveGeminiProfile {
  activeProfileId: string | null;
  probing: boolean;
}

const ACTIVE_PROFILE_POLL_MS = 5000;

export function useActiveGeminiProfile(
  profiles: TunnelConnection[],
  canStart: boolean,
  refreshSignal?: string | number,
): ActiveGeminiProfile {
  const geminiProfiles = profiles.filter(isGeminiProfile);
  const probeKey = geminiProfiles.map(profile => `${profile.id}:${profile.configuration_id ?? ""}:${profile.revision}`).join("|");
  const probeEnabled = canStart && geminiProfiles.length > 1;
  const [activeProfileId, setActiveProfileId] = useState<string | null>(null);
  const [resolvedKey, setResolvedKey] = useState<string | null>(null);
  const mounted = useRef(true);
  const sequence = useRef(0);
  const inFlight = useRef(false);
  const pollRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      ++sequence.current;
      inFlight.current = false;
    };
  }, []);

  useEffect(() => {
    if (!probeEnabled) {
      ++sequence.current;
      inFlight.current = false;
      setActiveProfileId(null);
      setResolvedKey(null);
      return;
    }
    const attempt = ++sequence.current;
    const candidates = geminiProfiles;
    let disposed = false;
    let pendingRefresh = false;
    const settle = (next: string | null) => {
      if (disposed || !mounted.current || attempt !== sequence.current) return;
      setActiveProfileId(next);
      setResolvedKey(probeKey);
    };
    const poll = (queueIfBusy = false) => {
      if (disposed || !mounted.current) return;
      if (inFlight.current) {
        if (queueIfBusy) pendingRefresh = true;
        return;
      }
      inFlight.current = true;
      let requests: Promise<CloudflareConnectionStatus>[];
      try {
        requests = candidates.map(profile => desktopApi.cloudflareConnection({ action: "status", profile_id: profile.id }));
      } catch {
        inFlight.current = false;
        settle(null);
        return;
      }
      void Promise.allSettled(requests)
        .then(results => {
          const statuses = results.map(result =>
            result.status === "fulfilled" && result.value !== null && typeof result.value === "object"
              ? result.value as CloudflareConnectionStatus
              : null);
          settle(selectActiveGeminiProfileId(candidates, statuses));
        })
        .catch(() => settle(null))
        .finally(() => {
          if (attempt !== sequence.current) return;
          inFlight.current = false;
          if (!disposed && mounted.current && pendingRefresh) {
            pendingRefresh = false;
            poll(false);
          }
        });
    };
    pollRef.current = () => poll(true);
    poll(false);
    const timer = window.setInterval(() => poll(false), ACTIVE_PROFILE_POLL_MS);
    return () => {
      disposed = true;
      ++sequence.current;
      inFlight.current = false;
      window.clearInterval(timer);
      if (pollRef.current === poll) pollRef.current = null;
    };
  }, [probeEnabled, probeKey]);

  const observedRefresh = useRef(refreshSignal);
  useEffect(() => {
    if (observedRefresh.current === refreshSignal) return;
    observedRefresh.current = refreshSignal;
    pollRef.current?.();
  }, [refreshSignal]);

  useEffect(() => {
    if (activeProfileId === null) return;
    if (!geminiProfiles.some(profile => profile.id === activeProfileId)) setActiveProfileId(null);
  }, [activeProfileId, probeKey]);

  const activeProfileExists = activeProfileId !== null && geminiProfiles.some(profile => profile.id === activeProfileId);
  return {
    activeProfileId: probeEnabled && activeProfileExists ? activeProfileId : null,
    probing: probeEnabled && resolvedKey !== probeKey,
  };
}
