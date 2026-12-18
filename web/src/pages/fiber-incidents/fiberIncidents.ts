export interface FiberIncident {
  id: number;
  status: string;
  startedAtUtc: string;
  aLocation: string;
  zLocation: string;
  startSpliceId: string;
  endSpliceId: string;
  routeState: string;
  routeRetrievedAtUtc: string | null;
  routeSourceRevision: string | null;
  onSiteContactName: string;
  onSiteContactPhone: string | null;
  onSiteContactEmail: string | null;
  closureReason: string | null;
  closureBrief: string | null;
  closureBriefGeneratedAtUtc: string | null;
  closedAtUtc: string | null;
}

export interface NetworkOrderCircuit {
  id: number;
  aLocation: string;
  zLocation: string;
  circuitNetworkOrderId: string;
  company: string;
  associatedCircuitNetworkOrderIds: string[];
  sortOrder: number;
}

export interface FiberIncidentDetailResponse {
  incident: FiberIncident;
  artifact?: IncidentArtifact | null;
  routeSnapshots: {
    id: number;
    kind: string;
    startSpliceId: string;
    endSpliceId: string;
    routeState: string;
    retrievedAtUtc: string | null;
    sourceRevision: string | null;
    sourceLinkNameSnapshot: string | null;
    totalMeasuredLengthM: number | null;
  }[];
  sections: {
    id: number;
    gisSpanId: string;
    name: string;
    /** Source span number and section; null when the source had none or the incident predates them. */
    spanNumber: string | null;
    section: string | null;
    fromNodeId: string;
    toNodeId: string;
    measuredLengthM: number | null;
    restorationState: string;
    restoredAtUtc: string | null;
  }[];
  routeSpans: { routeSnapshotId: number; incidentSectionId: number; sequence: number }[];
  routePoints: { id: number; routeSnapshotId: number; gisFeatureId: string; kind: string; name: string; sequence: number | null }[];
  circuits: { id: number; circuitNetworkOrderId: string; company: string; aLocation: string; zLocation: string }[];
  crewGroups: FiberIncidentCrewGroup[];
  timeline: {
    id: number;
    eventType: string;
    body: string | null;
    eventAtUtc: string;
    actorDisplayName: string | null;
  }[];
}

export interface IncidentArtifact {
  id: number;
  incidentId: number;
  type: string;
  status: string;
  mediaType: string;
  fileName: string;
  byteCount: number | null;
  sha256: string | null;
  generatedAtUtc: string | null;
  sourceRevision: string | null;
}

export interface FiberIncidentClosureResponse {
  incident: FiberIncidentDetailResponse;
  artifact: IncidentArtifact;
  briefGenerationId: string;
}

export const COMPANIES_KEY = ["fiber-incidents", "companies"] as const;

export interface IncidentCrewType {
  id: number;
  companyId: number;
  companyName: string;
  name: string;
  createdAtUtc: string;
  createdBy: number | null;
  updatedAtUtc: string;
  updatedBy: number | null;
}

export interface FiberIncidentCrewGroup {
  id: number;
  incidentId: number;
  crewTypeId: number;
  companyName: string;
  crewTypeName: string;
  crewCount: number;
  leadNames: string[];
  leadName: string | null;
  phone: string | null;
  email: string | null;
  dispatchedAtUtc: string | null;
  onSiteAtUtc: string | null;
  workStartedAtUtc: string | null;
  workCompletedAtUtc: string | null;
  releasedAtUtc: string | null;
  createdAtUtc: string;
  createdBy: number | null;
  updatedAtUtc: string;
  updatedBy: number | null;
}

export interface IncidentCompany {
  id: number;
  name: string;
  createdAtUtc: string;
  createdBy: number | null;
  updatedAtUtc: string;
  updatedBy: number | null;
  crewTypes: IncidentCrewType[];
}

export interface IncidentCommunicationRecipientGroup {
  company: string | null;
  recipients: string[];
}

export interface IncidentCommunicationPreview extends IncidentCommunicationRecipientGroup {
  circuits: { id: number; circuitNetworkOrderId: string; company: string; aLocation: string; zLocation: string }[];
  body: string;
}

export interface IncidentCommunicationView {
  communication: {
    id: number;
    incidentId: number;
    createdBy: number;
    createdAtUtc: string;
    updatedAtUtc: string;
    subject: string;
    body: string;
    recipientSnapshotJson: string;
    state: string;
  };
  deliveries: {
    id: number;
    communicationId: number;
    company: string | null;
    recipientSnapshotJson: string;
    operationalEmailId: number | null;
    deliveryId: number | null;
    status: string;
    sentAtUtc: string | null;
    failureDetail: string | null;
  }[];
  previews: IncidentCommunicationPreview[];
}

export interface IncidentCommunicationUpdateInput {
  subject: string;
  body: string;
  groups: IncidentCommunicationRecipientGroup[];
}

export interface FiberIncidentBoardIncident {
  incident: FiberIncident;
  ageMinutes: number;
  assignedCrewCount: number;
  dispatchedCrewCount: number;
  incompleteCrewCount: number;
  deployedCrewCount: number;
  crewBreakdown: FiberIncidentCrewBreakdown[];
  totalMeasuredLengthM: number | null;
  restoredMeasuredLengthM: number | null;
  restorationPercent: number | null;
  lengthMeasurementsComplete: boolean;
}

export interface FiberIncidentCrewBreakdown {
  companyName: string;
  crewTypeName: string;
  assignedCount: number;
  dispatchedCount: number;
  deployedCount: number;
  incompleteCount: number;
}

export interface FiberIncidentSpanOverlay {
  incidentId: number;
  sectionId: number;
  gisSpanId: string;
  name: string;
  restorationState: string;
  measuredLengthM: number | null;
  geometryGeoJson: string;
}

export interface FiberIncidentBoardResponse {
  totals: {
    activeIncidentCount: number;
    uniqueActiveSpanCount: number;
    totalUniqueSpanLengthM: number | null;
    lengthMeasurementsComplete: boolean;
    assignedCrewCount: number;
    dispatchedCrewCount: number;
    incompleteCrewCount: number;
    deployedCrewCount: number;
    crewBreakdown: FiberIncidentCrewBreakdown[];
  };
  incidents: FiberIncidentBoardIncident[];
  spanOverlays: FiberIncidentSpanOverlay[];
  gisLinks: {
    linkId: string;
    status: string;
    errorCode: string | null;
    lastAttemptAtUtc: string | null;
    lastSuccessAtUtc: string | null;
    sourceRevision: string | null;
  }[];
}

export interface CreateFiberIncidentInput {
  startedAt: string;
  aLocation: string;
  zLocation: string;
  startSpliceId: string;
  endSpliceId: string;
  onSiteContactName: string;
  onSiteContactPhone: string | null;
  onSiteContactEmail: string | null;
  circuitIds: number[];
  initialCrewGroups: {
    crewTypeId: number;
    crewCount: number;
    leadNames: string[];
    leadName: string | null;
    phone: string | null;
    email: string | null;
  }[];
}

const METERS_PER_MILE = 1609.344;

/** Fiber length as miles and kilometers, e.g. `{ mi: "3.42 mi", km: "5.50 km" }`; null when nothing is measured. */
export function fiberLength(meters: number | null | undefined): { mi: string; km: string } | null {
  if (meters == null || !Number.isFinite(meters)) return null;
  return { mi: `${(meters / METERS_PER_MILE).toFixed(2)} mi`, km: `${(meters / 1000).toFixed(2)} km` };
}

/** One-line length, prefixed with ≥ when some span lengths are unknown. */
export function formatFiberLength(meters: number | null | undefined, complete: boolean): string {
  const length = fiberLength(meters);
  if (!length) return "Length unknown";
  return `${complete ? "" : "≥ "}${length.mi} · ${length.km}`;
}

export function formatAge(minutes: number): string {
  const whole = Math.floor(minutes);
  const days = Math.floor(whole / 1440);
  const hours = Math.floor((whole % 1440) / 60);
  const remainder = whole % 60;
  return days > 0 ? `${days}d ${hours}h` : hours > 0 ? `${hours}h ${remainder}m` : `${remainder}m`;
}
