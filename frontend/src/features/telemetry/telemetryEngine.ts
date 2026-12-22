/**
 * seralis-telemetry client engine (TypeScript, 0 external deps):
 * Anti-lock-in 6-vendor extraction catalog, cross-layer root-cause incidents,
 * OLS linear drift RUL predictor, live Cisco/Huawei optical DOM CLI parser & OpenMetrics export.
 */

export interface VendorTelemetryProfile {
  id: string;
  vendor: string;
  platform: string;
  layers: string[];
  gnmiPath: string;
  snmpOid: string;
  cliCmd: string;
  bypassNote: string;
}

export interface DriftPoint {
  day: number;
  value: number;
}

export interface DriftSeries {
  id: string;
  deviceId: string;
  layer: "Optical" | "Microwave" | "VSAT BUC";
  metricName: string;
  unit: string;
  threshold: number;
  direction: "above" | "below";
  points: DriftPoint[];
}

export interface DriftForecast {
  series: DriftSeries;
  currentValue: number;
  slopePerDay: number;
  daysToFailure: number;
  severity: "critical" | "high" | "medium";
  summary: string;
}

export interface ParsedOpticalPort {
  port: string;
  tempC: number;
  biasMa: number;
  txDbm: number;
  rxDbm: number;
  status: "CRITICAL" | "WARNING" | "OK";
  note: string;
}

export interface CorrelatedIncidentCard {
  id: string;
  severity: "critical" | "high";
  rootLayer: string;
  rootCause: string;
  downstreamEffects: string[];
  suppressedCount: number;
  confidencePct: number;
  action: string;
}

export const ANTI_LOCKIN_PROFILES: VendorTelemetryProfile[] = [
  {
    id: "cisco",
    vendor: "Cisco",
    platform: "IOS-XE / ASR / Catalyst",
    layers: ["Optical", "Core"],
    gnmiPath: "/components/component/transceiver/state/*",
    snmpOid: "CISCO-ENTITY-SENSOR-MIB::entSensorValue (PEN 9)",
    cliCmd: "show interfaces transceiver detail",
    bypassNote: "Laser and Rx levels without a DNA Center or Prime licence.",
  },
  {
    id: "huawei",
    vendor: "Huawei",
    platform: "VRP (NE40E) & OptiX RTN",
    layers: ["Optical", "Microwave", "Core"],
    gnmiPath: "/ietf-microwave-radio-link:microwave-radio-link",
    snmpOid: "HUAWEI-ENTITY-EXTENT-MIB & OptiX RTN-MIB (PEN 2011)",
    cliCmd: "display transceiver verbose | display radio-link status",
    bypassNote: "Optical, RSL and ACM without an NCE or U2000 licence.",
  },
  {
    id: "ceragon",
    vendor: "Ceragon",
    platform: "FibeAir IP-50C / IP-50EX",
    layers: ["Microwave", "Optical"],
    gnmiPath: "/ietf-microwave-radio-link:carrier-termination",
    snmpOid: "CERAGON-MWRM-MIB RSL/MSE/ACM & G.826 (PEN 2281)",
    cliCmd: "radio show status | radio pm g826 show current",
    bypassNote: "ACM and G.826 counters without a NetMaster licence.",
  },
  {
    id: "ericsson",
    vendor: "Ericsson",
    platform: "MINI-LINK 6363 / 6600",
    layers: ["Microwave", "Optical"],
    gnmiPath: "/ietf-hardware:hardware/component/sensor-data",
    snmpOid: "ERICSSON-XF-RF-MIB RSL/Tx/XPI/ACM (PEN 193)",
    cliCmd: "show radio link performance",
    bypassNote: "RFC 8561 YANG and SNMPv3 without ENM.",
  },
  {
    id: "nokia",
    vendor: "Nokia",
    platform: "SR OS (7750 SR / IXR)",
    layers: ["Optical", "Core"],
    gnmiPath: "/state/port/transceiver/digital-diagnostic-monitoring",
    snmpOid: "TIMETRA-PORT-MIB DDM Rx/Tx/Bias/Temp (PEN 6527)",
    cliCmd: "show port detail",
    bypassNote: "Native gNMI and TIMETRA DDM without an NSP licence.",
  },
  {
    id: "vsat",
    vendor: "ST Engineering (Newtec/iDirect)",
    platform: "Dialog MDM5010 / Evolution X7",
    layers: ["VSAT"],
    gnmiPath: "local-rest:/api/v1/modem/status",
    snmpOid: "NEWTEC-DEMOD-MIB (PEN 5835) / IDIRECT-MIB (PEN 13732)",
    cliCmd: "show demod status | show buc telemetry",
    bypassNote: "Polls the modem and BUC directly, without the hub NMS.",
  },
];

export const SAMPLE_INCIDENTS: CorrelatedIncidentCard[] = [
  {
    id: "INC-01",
    severity: "critical",
    rootLayer: "OPTICAL FIBRE (DOM/DDM)",
    rootCause:
      "CORE-RTR-01 (Te1/0/1): Rx=-25.1 dBm (below the -24.0 dBm sensitivity), laser bias 78.5 mA, 412 CRC errors.",
    downstreamEffects: [
      "CORE-RTR-01: 6 OSPF flaps",
      "CORE-RTR-01: 3 BGP flaps",
      "CORE-RTR-01: 1,280 IPsec/IKEv2 packets lost",
    ],
    suppressedCount: 3,
    confidencePct: 94,
    action: "Clean the patch cord or replace the SFP+ before the link drops.",
  },
  {
    id: "INC-02",
    severity: "high",
    rootLayer: "MICROWAVE (RFC 8561)",
    rootCause:
      "ODU-FH-02 (FH-ALPHA-BETA): RSL=-71.5 dBm, ACM fell from 1024QAM to 16QAM, 14 SES (G.826).",
    downstreamEffects: ["Backhaul capacity down 62%"],
    suppressedCount: 1,
    confidencePct: 86,
    action: "Check antenna alignment, waveguide sealing and space diversity.",
  },
];

export const SAMPLE_DRIFT_SERIES: DriftSeries[] = [
  {
    id: "laser-bias",
    deviceId: "CORE-RTR-01 / SFP-0/2",
    layer: "Optical",
    metricName: "Laser bias current",
    unit: "mA",
    threshold: 85,
    direction: "above",
    points: [
      { day: 0, value: 55 },
      { day: 5, value: 61 },
      { day: 10, value: 67 },
      { day: 15, value: 73 },
    ],
  },
  {
    id: "fh-rsl",
    deviceId: "ODU-FH-02 / FH-ALPHA-BETA",
    layer: "Microwave",
    metricName: "Clear-sky RSL margin",
    unit: "dBm",
    threshold: -74,
    direction: "below",
    points: [
      { day: 0, value: -52 },
      { day: 10, value: -57 },
      { day: 20, value: -62 },
      { day: 30, value: -67 },
    ],
  },
];

export const SAMPLE_CISCO_CLI = `Port         Temp(C)  Volt(V)  Current(mA)  TxPower(dBm)  RxPower(dBm)
Te1/0/1      45.1     3.28     78.4         -2.2          -25.3
Te1/0/2      39.8     3.30     34.1         -1.8          -9.4`;

export const SAMPLE_HUAWEI_CLI = `XGigabitEthernet0/0/1 transceiver information:
  Temperature(C) : 47.0
  Bias Current(mA) : 79.5
  TX Power(dBm) : -1.9
  RX Power(dBm) : -24.8`;

export function computeDriftForecast(series: DriftSeries): DriftForecast {
  const n = series.points.length;
  const meanX = series.points.reduce((a, p) => a + p.day, 0) / n;
  const meanY = series.points.reduce((a, p) => a + p.value, 0) / n;
  const varX = series.points.reduce((a, p) => a + (p.day - meanX) ** 2, 0);
  const cov = series.points.reduce((a, p) => a + (p.day - meanX) * (p.value - meanY), 0);
  const slope = varX > 0 ? cov / varX : 0;
  const current = series.points[n - 1].value;
  const days =
    Math.abs(slope) > 1e-4 ? Math.max(0, Math.round(((series.threshold - current) / slope) * 10) / 10) : 999;
  const severity = days <= 7 ? "critical" : days <= 21 ? "high" : "medium";
  return {
    series,
    currentValue: current,
    slopePerDay: Math.round(slope * 100) / 100,
    daysToFailure: days,
    severity,
    summary: `Slope ${slope >= 0 ? "+" : ""}${Math.round(slope * 100) / 100} ${series.unit} per day, reaches the ${series.threshold} ${series.unit} threshold in about ${days} day(s).`,
  };
}

export function parseOpticalCliClient(raw: string): ParsedOpticalPort[] {
  const out: ParsedOpticalPort[] = [];
  const ciscoRe =
    /^((?:Gi|Te|Hu|Fo|Tw|Eth)[\w/.-]+)\s+(-?\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)\s+(-?\d+(?:\.\d+)?)/gm;
  for (const m of raw.matchAll(ciscoRe)) {
    const rx = Number(m[6]);
    const bias = Number(m[4]);
    const status = rx <= -24 ? "CRITICAL" : bias >= 75 || rx <= -22 ? "WARNING" : "OK";
    out.push({
      port: m[1],
      tempC: Number(m[2]),
      biasMa: bias,
      txDbm: Number(m[5]),
      rxDbm: rx,
      status,
      note:
        status === "CRITICAL"
          ? "Rx below sensitivity (-24 dBm): the link may drop at any time."
          : status === "WARNING"
            ? "High laser bias (>75 mA): the SFP is ageing."
            : "Optical levels are normal.",
    });
  }
  if (out.length > 0) return out;

  const hPort = /^((?:XGigabitEthernet|GigabitEthernet|100GE|40GE)[\w/.-]+)\s+transceiver/m.exec(raw);
  const hTemp = /Temperature\s*\(\s*C\s*\)\s*:\s*(-?\d+(?:\.\d+)?)/i.exec(raw);
  const hBias = /Bias Current\s*\(\s*mA\s*\)\s*:\s*(\d+(?:\.\d+)?)/i.exec(raw);
  const hTx = /TX Power\s*\(\s*dBm\s*\)\s*:\s*(-?\d+(?:\.\d+)?)/i.exec(raw);
  const hRx = /RX Power\s*\(\s*dBm\s*\)\s*:\s*(-?\d+(?:\.\d+)?)/i.exec(raw);
  if (hPort && hTx && hRx) {
    const rx = Number(hRx[1]);
    const bias = hBias ? Number(hBias[1]) : 30;
    const status = rx <= -24 ? "CRITICAL" : bias >= 75 ? "WARNING" : "OK";
    out.push({
      port: hPort[1],
      tempC: hTemp ? Number(hTemp[1]) : 42,
      biasMa: bias,
      txDbm: Number(hTx[1]),
      rxDbm: rx,
      status,
      note:
        status === "CRITICAL"
          ? "Huawei Rx below sensitivity (-24 dBm): replace the patch cord or the SFP."
          : "Huawei optical levels read without NCE.",
    });
  }
  return out;
}

export function buildSampleOpenMetrics(): string {
  return [
    "# HELP seralis_optical_rx_power_dbm Optical transceiver DOM received power in dBm",
    "# TYPE seralis_optical_rx_power_dbm gauge",
    'seralis_optical_rx_power_dbm{device="CORE-RTR-01",port="Te1/0/1"} -25.1',
    'seralis_optical_laser_bias_ma{device="CORE-RTR-01",port="Te1/0/1"} 78.5',
    "# HELP seralis_microwave_rsl_dbm Microwave radio link RSL in dBm (RFC 8561)",
    "# TYPE seralis_microwave_rsl_dbm gauge",
    'seralis_microwave_rsl_dbm{device="ODU-FH-02",link="FH-ALPHA-BETA",acm="16QAM"} -71.5',
    "# HELP seralis_vsat_esno_db VSAT demodulator Es/N0 in dB (DVB-S2X)",
    "# TYPE seralis_vsat_esno_db gauge",
    'seralis_vsat_esno_db{device="VSAT-MODEM-03",terminal="TERM-BACKUP-C",modcod="8PSK 3/4"} 11.4',
    "# EOF",
  ].join("\n");
}
