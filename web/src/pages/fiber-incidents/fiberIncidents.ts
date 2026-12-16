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
    fromNodeId: string;
    toNodeId: string;
    measuredLengthM: number | null;
    restorationState: string;
    restoredAtUtc: string | null;
  }[];
  routeSpans: { routeSnapshotId: number; incidentSectionId: number; sequence: number }[];
  routePoints: { id: number; routeSnapshotId: number; gisFeatureId: string; kind: string; name: string; sequence: number | null }[];
  circuits: { id: number; circuitNetworkOrderId: string; company: string; aLocation: string; zLocation: string }[];
  crews: {
    id: number;
    crewIdentityId: number;
    crewType: string;
    companyName: string | null;
    crewName: string;
    leadName: string | null;
    dispatchedAtUtc: string | null;
    onSiteAtUtc: string | null;
    workStartedAtUtc: string | null;
    workCompletedAtUtc: string | null;
  }[];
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
}

export interface IncidentCrewIdentity {
  id: number;
  crewType: "AECC" | "CONTRACTOR";
  companyName: string | null;
  crewName: string;
  leadName: string | null;
  email: string | null;
  phone: string | null;
  createdAtUtc: string;
  createdBy: number | null;
  updatedAtUtc: string;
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
  deployedAeccCrewCount: number;
  deployedContractorCrewCount: number;
  totalMeasuredLengthM: number | null;
  restoredMeasuredLengthM: number | null;
  restorationPercent: number | null;
  lengthMeasurementsComplete: boolean;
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
    deployedAeccCrewCount: number;
    deployedContractorCrewCount: number;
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
  initialCrews: {
    crewType: "AECC" | "CONTRACTOR";
    companyName: string | null;
    crewName: string;
    leadName: string | null;
    email: string | null;
    phone: string | null;
  }[];
}
