/**
 * server.js (ESM) — Minimal & Stable
 * Goal: Vapi → /create-booking → TaxiCaller Official Booker API
 *
 * Kept:
 * - Express
 * - /routes-check
 * - /taxicaller/official-jwt-check (protected by PROBE_SECRET)
 * - /create-booking (supports direct JSON + Vapi tool-calls)
 * - Google geocode + directions
 * - Official JWT via GET /api/v1/jwt/for-key
 * - Booker order via POST /api/v1/booker/order
 * - Create Schedule Booking
 */

import express from "express";

import {
  createClient
} from "@supabase/supabase-js";

import {
  createHmac,
  randomUUID,
  timingSafeEqual
} from "node:crypto";

console.log("BOOT:", new Date().toISOString());

const app = express();

/**
 * =========================
 * BODY PARSING
 * =========================
 * We accept EVERYTHING as text to avoid express.json() crashes.
 * We JSON.parse manually in parseBodyOnce().
 */
app.use(express.text({ type: "*/*", limit: "2mb" }));
/**
 * =========================
 * VAPI WEBHOOK SECURITY
 * =========================
 */

function getRawRequestBody(req) {
  if (typeof req.body === "string") {
    return req.body;
  }

  if (Buffer.isBuffer(req.body)) {
    return req.body.toString("utf8");
  }

  return "";
}

function verifyVapiHmac(req) {
  if (!VAPI_WEBHOOK_SECRET) {
    console.error(
      "[VAPI WEBHOOK] Missing VAPI_WEBHOOK_SECRET"
    );

    return {
      valid: false,
      reason: "server_not_configured"
    };
  }

  const timestamp = String(
    req.header("x-timestamp") || ""
  ).trim();

  const receivedSignature = String(
    req.header("x-signature") || ""
  )
    .trim()
    .replace(/^sha256=/i, "");

  const rawBody =
    getRawRequestBody(req);

  if (
    !timestamp ||
    !receivedSignature ||
    !rawBody
  ) {
    return {
      valid: false,
      reason: "missing_signature_fields"
    };
  }

  const timestampMs =
    Number(timestamp);

  if (!Number.isFinite(timestampMs)) {
    return {
      valid: false,
      reason: "invalid_timestamp"
    };
  }

  /*
   * Reject webhooks older than five minutes
   * to reduce replay attacks.
   */
  const ageMs =
    Math.abs(
      Date.now() - timestampMs
    );

  if (ageMs > 5 * 60 * 1000) {
    return {
      valid: false,
      reason: "expired_timestamp"
    };
  }

  /*
   * Must match the Vapi credential:
   * algorithm: sha256
   * encoding: hex
   * payloadFormat: {timestamp}.{body}
   */
  const signedContent =
    `${timestamp}.${rawBody}`;

  const expectedSignature =
    createHmac(
      "sha256",
      VAPI_WEBHOOK_SECRET
    )
      .update(
        signedContent,
        "utf8"
      )
      .digest("hex");

  const expectedBuffer =
    Buffer.from(
      expectedSignature,
      "utf8"
    );

  const receivedBuffer =
    Buffer.from(
      receivedSignature,
      "utf8"
    );

  const valid =
    expectedBuffer.length ===
      receivedBuffer.length &&
    timingSafeEqual(
      expectedBuffer,
      receivedBuffer
    );

  return {
    valid,
    reason:
      valid
        ? null
        : "signature_mismatch"
  };
}

function parseStructuredOutputResult(result) {
  if (
    result &&
    typeof result === "object" &&
    !Array.isArray(result)
  ) {
    return result;
  }

  if (typeof result === "string") {
    try {
      const parsed =
        JSON.parse(result);

      if (
        parsed &&
        typeof parsed === "object" &&
        !Array.isArray(parsed)
      ) {
        return parsed;
      }
    } catch {
      return null;
    }
  }

  return null;
}

function slackSafe(
  value,
  maxLength = 1000
) {
  return String(
    value ?? ""
  )
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .trim()
    .slice(
      0,
      maxLength
    );
}

function getComplaintOutput(
  structuredOutputs
) {
  
  if (
    !structuredOutputs ||
    typeof structuredOutputs !== "object"
  ) {
    return null;
  }

  const matchingOutput =
    Object.values(
      structuredOutputs
    ).find(
      (output) =>
        output?.name ===
        COMPLAINT_STRUCTURED_OUTPUT_NAME
    );

  if (!matchingOutput) {
    return null;
  }

  return parseStructuredOutputResult(
    matchingOutput.result
  );
}
function getLostPropertyOutput(
  structuredOutputs
) {
  if (
    !structuredOutputs ||
    typeof structuredOutputs !==
      "object"
  ) {
    return null;
  }

  const matchingOutput =
    Object.values(
      structuredOutputs
    ).find(
      (output) =>
        output?.name ===
        LOST_PROPERTY_STRUCTURED_OUTPUT_NAME
    );

  if (!matchingOutput) {
    return null;
  }

  return parseStructuredOutputResult(
    matchingOutput.result
  );
}
const COMPLAINT_STATUS_LABELS =
  Object.freeze({
    new: "Nueva",
    in_progress: "En proceso",
    customer_contacted:
      "Cliente contactado",
    resolved: "Resuelta"
  });

const COMPLAINT_SEVERITY_LABELS =
  Object.freeze({
    low: "Baja",
    medium: "Media",
    high: "Alta",
    emergency: "Emergencia",
    not_determined:
      "No determinada"
  });

const COMPLAINT_ACTION_LABELS =
  Object.freeze({
    supervisor_callback:
      "Devolución de llamada del supervisor",

    safety_escalation:
      "Escalamiento inmediato de seguridad",

    investigate_driver:
      "Investigar al conductor",

    refund_or_fare_review:
      "Revisar tarifa o reembolso",

    lost_property_follow_up:
      "Seguimiento de objeto perdido",

    booking_review:
      "Revisar la reservación",

    customer_service_follow_up:
      "Seguimiento de servicio al cliente",

    none_specified:
      "No especificada",

    other:
      "Otra"
  });

function nullableComplaintText(
  value,
  maxLength = 2000
) {
  const text =
    String(value ?? "")
      .trim()
      .slice(0, maxLength);

  return text || null;
}

function createComplaintCaseNumber() {
  const datePart =
    new Intl.DateTimeFormat(
      "en-CA",
      {
        timeZone:
          "America/New_York",

        year:
          "numeric",

        month:
          "2-digit",

        day:
          "2-digit"
      }
    )
      .format(new Date())
      .replace(/-/g, "");

  const suffix =
    randomUUID()
      .replace(/-/g, "")
      .slice(0, 6)
      .toUpperCase();

  return `CMP-${datePart}-${suffix}`;
}

function getComplaintCustomerPhone(
  message
) {
  const phone =
    String(
      message?.customer?.number ||
      message?.call?.customer?.number ||
      message?.call?.customer
        ?.phoneNumber ||
      ""
    ).trim();

  return isLikelyE164(phone)
    ? phone
    : null;
}

async function getComplaintCaseByCallId(
  callId
) {
  const supabase =
    getSupabaseAdmin();

  const {
    data,
    error
  } = await supabase
    .from("complaint_cases")
    .select("*")
    .eq(
      "call_id",
      callId
    )
    .maybeSingle();

  if (error) {
    throw new Error(
      `Complaint lookup failed: ${error.message}`
    );
  }

  return data || null;
}

async function createOrGetComplaintCase({
  complaint,
  message
}) {
  const callId =
    String(
      message?.call?.id || ""
    ).trim();

  if (!callId) {
    throw new Error(
      "Complaint report is missing call ID"
    );
  }

  const existing =
    await getComplaintCaseByCallId(
      callId
    );

  if (existing) {
    return {
      created: false,
      record: existing
    };
  }

  const nowIso =
    new Date().toISOString();

  const row = {
    case_number:
      createComplaintCaseNumber(),

    call_id:
      callId,

    status:
      "new",

    category:
      nullableComplaintText(
        complaint?.category,
        100
      ),

    severity:
      nullableComplaintText(
        complaint?.severity,
        50
      ),

    summary:
      nullableComplaintText(
        complaint?.summary,
        3000
      ),

    customer_name:
      nullableComplaintText(
        complaint?.customer_name,
        200
      ),

    customer_phone_e164:
      getComplaintCustomerPhone(
        message
      ),

    driver_mentioned:
      nullableComplaintText(
        complaint?.driver_mentioned,
        300
      ),

    vehicle_unit_mentioned:
      nullableComplaintText(
        complaint
          ?.vehicle_unit_mentioned,
        200
      ),

    incident_date_or_time:
      nullableComplaintText(
        complaint
          ?.incident_date_or_time,
        300
      ),

    incident_location:
      nullableComplaintText(
        complaint?.incident_location,
        1000
      ),

    immediate_safety_risk:
      complaint
        ?.immediate_safety_risk === true,

    callback_requested:
      complaint
        ?.callback_requested === true,

    requested_resolution:
      nullableComplaintText(
        complaint
          ?.requested_resolution,
        2000
      ),

    follow_up_action:
      nullableComplaintText(
        complaint?.follow_up_action,
        100
      ),

    status_updated_at:
      nowIso,

    updated_at:
      nowIso
  };

  const supabase =
    getSupabaseAdmin();

  const {
    data,
    error
  } = await supabase
    .from("complaint_cases")
    .insert(row)
    .select("*")
    .single();

  if (!error) {
    return {
      created: true,
      record: data
    };
  }

  /*
   * If Vapi retried simultaneously,
   * the unique call_id constraint may
   * already have created the record.
   */
  if (
    String(error.code || "") ===
    "23505"
  ) {
    const duplicate =
      await getComplaintCaseByCallId(
        callId
      );

    if (duplicate) {
      return {
        created: false,
        record: duplicate
      };
    }
  }

  throw new Error(
    `Complaint insert failed: ${error.message}`
  );
}

function buildComplaintSlackPayload(
  complaintCase
) {
  const statusValue =
    complaintCase?.status ||
    "new";

  const severityValue =
    complaintCase?.severity ||
    "not_determined";

  const status =
    COMPLAINT_STATUS_LABELS[
      statusValue
    ] || statusValue;

  const severity =
    COMPLAINT_SEVERITY_LABELS[
      severityValue
    ] || severityValue;

  const actionValue =
    complaintCase
      ?.follow_up_action ||
    "none_specified";

  const followUpAction =
    COMPLAINT_ACTION_LABELS[
      actionValue
    ] || actionValue;

  const responsible =
    complaintCase
      ?.assigned_to_slack_user_name ||
    "Sin asignar";

 const customerPhone =
  complaintCase
    ?.customer_phone_e164
    ? String(
        complaintCase
          .customer_phone_e164
      ).trim()
    : "No disponible";

  const risk =
    complaintCase
      ?.immediate_safety_risk
      ? "Sí — atención inmediata"
      : "No detectado";

  const callback =
    complaintCase
      ?.callback_requested
      ? "Sí"
      : "No";

  let title =
    `📋 Queja ${complaintCase.case_number}`;

  if (
    severityValue === "high"
  ) {
    title =
      `⚠️ Queja prioritaria ${complaintCase.case_number}`;
  }

  if (
    severityValue ===
      "emergency" ||
    complaintCase
      ?.immediate_safety_risk
  ) {
    title =
      `🚨 QUEJA URGENTE ${complaintCase.case_number}`;
  }

  const field = (
    label,
    value,
    maxLength = 700
  ) => ({
    type:
      "mrkdwn",

    text:
      `*${label}*\n${
        slackSafe(
          value ||
          "No indicado",
          maxLength
        )
      }`
  });

  const blocks = [
    {
      type:
        "header",

      text: {
        type:
          "plain_text",

        text:
          title.slice(
            0,
            150
          ),

        emoji:
          true
      }
    },

    {
      type:
        "section",

      fields: [
        field(
          "Estado",
          status
        ),

        field(
          "Prioridad",
          severity
        ),

        field(
          "Categoría",
          complaintCase.category
        ),

        field(
          "Responsable",
          responsible
        )
      ]
    },

    {
      type:
        "section",

      text: {
        type:
          "mrkdwn",

        text:
          `*Resumen*\n${
            slackSafe(
              complaintCase.summary ||
              "No disponible",
              2000
            )
          }`
      }
    },

    {
      type:
        "section",

      fields: [
        field(
          "Cliente",
          complaintCase.customer_name
        ),

        field(
          "Teléfono",
          customerPhone
        ),

        field(
          "Conductor",
          complaintCase.driver_mentioned
        ),

        field(
          "Unidad",
          complaintCase
            .vehicle_unit_mentioned
        ),

        field(
          "Fecha u hora",
          complaintCase
            .incident_date_or_time
        ),

        field(
          "Lugar",
          complaintCase
            .incident_location
        )
      ]
    },

    {
      type:
        "section",

      fields: [
        field(
          "Riesgo inmediato",
          risk
        ),

        field(
          "Devolución de llamada",
          callback
        ),

        field(
          "Resolución solicitada",
          complaintCase
            .requested_resolution,
          1000
        ),

        field(
          "Acción operativa",
          followUpAction,
          1000
        )
      ]
    },

    {
      type:
        "context",

      elements: [
        {
          type:
            "mrkdwn",

          text:
            `*Llamada:* ${
              slackSafe(
                complaintCase.call_id,
                200
              )
            } • Este reporte resume una alegación y no verifica los hechos.`
        }
      ]
    }
  ];

  if (
    statusValue !== "resolved"
  ) {
    const buttons = [];

    if (
      statusValue !==
      "in_progress"
    ) {
      buttons.push({
        type:
          "button",

        action_id:
          "complaint_status_in_progress",

        text: {
          type:
            "plain_text",

          text:
            "Tomar caso",

          emoji:
            true
        },

        style:
          "primary",

        value:
          complaintCase.id
      });
    }

    if (
      statusValue !==
      "customer_contacted"
    ) {
      buttons.push({
        type:
          "button",

        action_id:
          "complaint_status_customer_contacted",

        text: {
          type:
            "plain_text",

          text:
            "Cliente contactado",

          emoji:
            true
        },

        value:
          complaintCase.id
      });
    }

    buttons.push({
      type:
        "button",

      action_id:
        "complaint_status_resolved",

      text: {
        type:
          "plain_text",

        text:
          "Resolver",

        emoji:
          true
      },

      value:
        complaintCase.id
    });

    blocks.push({
      type:
        "actions",

      block_id:
        "complaint_status_actions",

      elements:
        buttons
    });
  }

  return {
    text:
      `${complaintCase.case_number}: ${
        complaintCase.summary ||
        "Nueva queja de cliente"
      }`,

    blocks
  };
}

async function markComplaintSlackSent({
  complaintCaseId,
  slackStatus
}) {
  const nowIso =
    new Date().toISOString();

  const supabase =
    getSupabaseAdmin();

  const {
    error
  } = await supabase
    .from("complaint_cases")
    .update({
      slack_notification_sent:
        true,

      slack_status:
        slackStatus,

      updated_at:
        nowIso
    })
    .eq(
      "id",
      complaintCaseId
    );

  if (error) {
    throw new Error(
      `Complaint Slack status update failed: ${error.message}`
    );
  }
}

async function sendComplaintToSlack({
  complaint,
  message
}) {
  if (
    !SLACK_COMPLAINT_WEBHOOK_URL
  ) {
    throw new Error(
      "Missing env var: SLACK_COMPLAINT_WEBHOOK_URL"
    );
  }

  const {
    created,
    record
  } =
    await createOrGetComplaintCase({
      complaint,
      message
    });

  /*
   * Do not send a duplicate Slack
   * message if Vapi retries a report
   * that was already delivered.
   */
  if (
    !created &&
    record.slack_notification_sent
  ) {
    console.log(
      "[COMPLAINT] duplicate suppressed",
      {
        caseNumber:
          record.case_number,

        callId:
          record.call_id
      }
    );

    return {
      sent:
        false,

      deduplicated:
        true,

      status:
        record.slack_status ||
        200,

      caseRecord:
        record
    };
  }

  const payload =
    buildComplaintSlackPayload(
      record
    );

  const response =
    await fetch(
      SLACK_COMPLAINT_WEBHOOK_URL,
      {
        method:
          "POST",

        headers: {
          "content-type":
            "application/json"
        },

        body:
          JSON.stringify(
            payload
          )
      }
    );

  const responseText =
    await response.text();

  if (!response.ok) {
    throw new Error(
      `Slack webhook failed with HTTP ${response.status}: ${responseText.slice(
        0,
        200
      )}`
    );
  }

  await markComplaintSlackSent({
    complaintCaseId:
      record.id,

    slackStatus:
      response.status
  });

  return {
    sent:
      true,

    deduplicated:
      false,

    status:
      response.status,

    caseRecord: {
      ...record,

      slack_notification_sent:
        true,

      slack_status:
        response.status
    }
  };
}

function verifySlackSignature(req) {
  if (
    !SLACK_SIGNING_SECRET
  ) {
    return {
      valid:
        false,

      reason:
        "server_not_configured"
    };
  }

  const timestamp =
    String(
      req.header(
        "x-slack-request-timestamp"
      ) || ""
    ).trim();

  const receivedSignature =
    String(
      req.header(
        "x-slack-signature"
      ) || ""
    ).trim();

  const rawBody =
    getRawRequestBody(req);

  const timestampSeconds =
    Number(timestamp);

  if (
    !timestamp ||
    !receivedSignature ||
    !rawBody ||
    !Number.isFinite(
      timestampSeconds
    )
  ) {
    return {
      valid:
        false,

      reason:
        "missing_signature_fields"
    };
  }

  const ageMs =
    Math.abs(
      Date.now() -
      timestampSeconds * 1000
    );

  if (
    ageMs >
    5 * 60 * 1000
  ) {
    return {
      valid:
        false,

      reason:
        "expired_timestamp"
    };
  }

  const baseString =
    `v0:${timestamp}:${rawBody}`;

  const expectedSignature =
    `v0=${
      createHmac(
        "sha256",
        SLACK_SIGNING_SECRET
      )
        .update(
          baseString,
          "utf8"
        )
        .digest("hex")
    }`;

  const expectedBuffer =
    Buffer.from(
      expectedSignature,
      "utf8"
    );

  const receivedBuffer =
    Buffer.from(
      receivedSignature,
      "utf8"
    );

  const valid =
    expectedBuffer.length ===
      receivedBuffer.length &&
    timingSafeEqual(
      expectedBuffer,
      receivedBuffer
    );

  return {
    valid,

    reason:
      valid
        ? null
        : "signature_mismatch"
  };
}

function parseSlackInteraction(
  req
) {
  const rawBody =
    getRawRequestBody(req);

  const parameters =
    new URLSearchParams(
      rawBody
    );

  const payloadText =
    parameters.get(
      "payload"
    );

  if (!payloadText) {
    throw new Error(
      "Missing Slack interaction payload"
    );
  }

  return JSON.parse(
    payloadText
  );
}

function isValidComplaintCaseId(
  value
) {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i
    .test(
      String(value || "")
    );
}

function validateSlackResponseUrl(
  value
) {
  const url =
    new URL(
      String(value || "")
    );

  if (
    url.protocol !== "https:" ||
    url.hostname !==
      "hooks.slack.com"
  ) {
    throw new Error(
      "Invalid Slack response URL"
    );
  }

  return url.toString();
}

async function handleComplaintSlackInteraction(
  payload
) {
  const action =
    payload?.actions?.[0];

  const statusByActionId = {
    complaint_status_in_progress:
      "in_progress",

    complaint_status_customer_contacted:
      "customer_contacted",

    complaint_status_resolved:
      "resolved"
  };

  const nextStatus =
    statusByActionId[
      action?.action_id
    ];

  if (!nextStatus) {
    throw new Error(
      "Unsupported Slack action"
    );
  }

  const complaintCaseId =
    String(
      action?.value || ""
    ).trim();

  if (
    !isValidComplaintCaseId(
      complaintCaseId
    )
  ) {
    throw new Error(
      "Invalid complaint case ID"
    );
  }

  const slackUserId =
    String(
      payload?.user?.id || ""
    )
      .trim()
      .slice(0, 100);

  const slackUserName =
    String(
      payload?.user?.username ||
      payload?.user?.name ||
      payload?.user?.id ||
      "Slack user"
    )
      .trim()
      .slice(0, 200);

  if (!slackUserId) {
    throw new Error(
      "Missing Slack user ID"
    );
  }

  const responseUrl =
    validateSlackResponseUrl(
      payload?.response_url
    );

  const nowIso =
    new Date().toISOString();

  const update = {
    status:
      nextStatus,

    assigned_to_slack_user_id:
      slackUserId,

    assigned_to_slack_user_name:
      slackUserName,

    last_action_by_slack_user_id:
      slackUserId,

    last_action_by_slack_user_name:
      slackUserName,

    status_updated_at:
      nowIso,

    resolved_at:
      nextStatus ===
        "resolved"
        ? nowIso
        : null,

    updated_at:
      nowIso
  };

  const supabase =
    getSupabaseAdmin();

  const {
    data,
    error
  } = await supabase
    .from("complaint_cases")
    .update(update)
    .eq(
      "id",
      complaintCaseId
    )
    .select("*")
    .single();

  if (error) {
    throw new Error(
      `Complaint status update failed: ${error.message}`
    );
  }

  const updatedPayload =
    buildComplaintSlackPayload(
      data
    );

  const slackResponse =
    await fetch(
      responseUrl,
      {
        method:
          "POST",

        headers: {
          "content-type":
            "application/json"
        },

        body:
          JSON.stringify({
            ...updatedPayload,

            replace_original:
              true
          })
      }
    );

  const responseText =
    await slackResponse.text();

  if (
    !slackResponse.ok
  ) {
    throw new Error(
      `Slack message update failed with HTTP ${slackResponse.status}: ${responseText.slice(
        0,
        200
      )}`
    );
  }

  console.log(
    "[SLACK COMPLAINT] status updated",
    {
      caseNumber:
        data.case_number,

      status:
        data.status,

      slackUserId
    }
  );
}
const LOST_PROPERTY_STATUS_LABELS =
  Object.freeze({
    new:
      "Nuevo",

    in_progress:
      "En proceso",

    driver_contacted:
      "Conductor contactado",

    found:
      "Objeto encontrado",

    returned:
      "Devuelto al cliente",

    closed_not_found:
      "Cerrado — no localizado"
  });

const LOST_PROPERTY_CATEGORY_LABELS =
  Object.freeze({
    phone:
      "Teléfono",

    wallet:
      "Cartera",

    keys:
      "Llaves",

    bag:
      "Bolso o equipaje",

    documents:
      "Documentos",

    clothing:
      "Ropa",

    electronics:
      "Electrónico",

    jewelry:
      "Joyería",

    medical_item:
      "Artículo médico",

    other:
      "Otro",

    not_determined:
      "No determinado"
  });

function createLostPropertyCaseNumber() {
  const datePart =
    new Intl.DateTimeFormat(
      "en-CA",
      {
        timeZone:
          "America/New_York",

        year:
          "numeric",

        month:
          "2-digit",

        day:
          "2-digit"
      }
    )
      .format(
        new Date()
      )
      .replace(
        /-/g,
        ""
      );

  const suffix =
    randomUUID()
      .replace(
        /-/g,
        ""
      )
      .slice(
        0,
        6
      )
      .toUpperCase();

  return `LF-${datePart}-${suffix}`;
}

async function getLostPropertyCaseByCallId(
  callId
) {
  const supabase =
    getSupabaseAdmin();

  const {
    data,
    error
  } = await supabase
    .from(
      "lost_property_cases"
    )
    .select("*")
    .eq(
      "call_id",
      callId
    )
    .maybeSingle();

  if (error) {
    throw new Error(
      `Lost property lookup failed: ${error.message}`
    );
  }

  return data || null;
}

async function createOrGetLostPropertyCase({
  lostProperty,
  message
}) {
  const callId =
    String(
      message?.call?.id ||
      ""
    ).trim();

  if (!callId) {
    throw new Error(
      "Lost property report is missing call ID"
    );
  }

  const existing =
    await getLostPropertyCaseByCallId(
      callId
    );

  if (existing) {
    return {
      created:
        false,

      record:
        existing
    };
  }

  const nowIso =
    new Date()
      .toISOString();

  const row = {
    case_number:
      createLostPropertyCaseNumber(),

    call_id:
      callId,

    status:
      "new",

    summary:
      nullableComplaintText(
        lostProperty?.summary,
        3000
      ),

    item_category:
      nullableComplaintText(
        lostProperty
          ?.item_category,
        100
      ),

    item_description:
      nullableComplaintText(
        lostProperty
          ?.item_description,
        2000
      ),

    distinguishing_features:
      nullableComplaintText(
        lostProperty
          ?.distinguishing_features,
        2000
      ),

    lost_date_or_time:
      nullableComplaintText(
        lostProperty
          ?.lost_date_or_time,
        500
      ),

    pickup_location:
      nullableComplaintText(
        lostProperty
          ?.pickup_location,
        1000
      ),

    destination_location:
      nullableComplaintText(
        lostProperty
          ?.destination_location,
        1000
      ),

    last_seen_location:
      nullableComplaintText(
        lostProperty
          ?.last_seen_location,
        1000
      ),

    driver_mentioned:
      nullableComplaintText(
        lostProperty
          ?.driver_mentioned,
        300
      ),

    vehicle_unit_mentioned:
      nullableComplaintText(
        lostProperty
          ?.vehicle_unit_mentioned,
        300
      ),

    related_booking_id:
  nullableComplaintText(
    lostProperty
      ?.related_booking_id,
    300
  ),

callback_requested:
  lostProperty
    ?.callback_requested === true,

requested_follow_up:
  nullableComplaintText(
    lostProperty
      ?.requested_follow_up,
    1000
  ),

customer_name:
      nullableComplaintText(
        lostProperty
          ?.customer_name,
        300
      ),

    customer_phone_e164:
      getComplaintCustomerPhone(
        message
      ),

    status_updated_at:
      nowIso,

    updated_at:
      nowIso
  };

  const supabase =
    getSupabaseAdmin();

  const {
    data,
    error
  } = await supabase
    .from(
      "lost_property_cases"
    )
    .insert(row)
    .select("*")
    .single();

  if (!error) {
    return {
      created:
        true,

      record:
        data
    };
  }

  /*
   * Protect against two simultaneous
   * deliveries of the same call.
   */
  if (
    String(
      error.code || ""
    ) === "23505"
  ) {
    const duplicate =
      await getLostPropertyCaseByCallId(
        callId
      );

    if (duplicate) {
      return {
        created:
          false,

        record:
          duplicate
      };
    }
  }

  throw new Error(
    `Lost property insert failed: ${error.message}`
  );
}

function buildLostPropertySlackPayload(
  lostPropertyCase
) {
  const statusValue =
    lostPropertyCase
      ?.status ||
    "new";

  const status =
    LOST_PROPERTY_STATUS_LABELS[
      statusValue
    ] || statusValue;

  const categoryValue =
    lostPropertyCase
      ?.item_category ||
    "not_determined";

  const category =
    LOST_PROPERTY_CATEGORY_LABELS[
      categoryValue
    ] || categoryValue;

  const responsible =
    lostPropertyCase
      ?.assigned_to_slack_user_name ||
    "Sin asignar";

  const customerPhone =
    lostPropertyCase
      ?.customer_phone_e164
      ? String(
          lostPropertyCase
            .customer_phone_e164
        ).trim()
      : "No disponible";
const callbackRequested =
  lostPropertyCase
    ?.callback_requested
    ? "Sí"
    : "No";
  
  const field = (
    label,
    value,
    maxLength = 700
  ) => ({
    type:
      "mrkdwn",

    text:
      `*${label}*\n${
        slackSafe(
          value ||
          "No indicado",
          maxLength
        )
      }`
  });

  const title =
    `🧳 OBJETO PERDIDO · ${lostPropertyCase.case_number}`;

  const blocks = [
    {
      type:
        "header",

      text: {
        type:
          "plain_text",

        text:
          title.slice(
            0,
            150
          ),

        emoji:
          true
      }
    },

    {
      type:
        "section",

      fields: [
        field(
          "Estado",
          status
        ),

        field(
          "Responsable",
          responsible
        ),

        field(
          "Categoría",
          category
        ),

        field(
          "Objeto",
          lostPropertyCase
            .item_description
        )
      ]
    },

    {
      type:
        "section",

      text: {
        type:
          "mrkdwn",

        text:
          `*Resumen*\n${
            slackSafe(
              lostPropertyCase
                .summary ||
              "No disponible",
              2000
            )
          }`
      }
    },

    {
      type:
        "section",

      fields: [
        field(
          "Características",
          lostPropertyCase
            .distinguishing_features,
          1000
        ),

        field(
          "Fecha u hora",
          lostPropertyCase
            .lost_date_or_time
        ),

        field(
          "Visto por última vez",
          lostPropertyCase
            .last_seen_location,
          1000
        ),

        field(
          "Unidad",
          lostPropertyCase
            .vehicle_unit_mentioned
        ),

        field(
          "Conductor",
          lostPropertyCase
            .driver_mentioned
        ),

        field(
  "Reservación",
  lostPropertyCase
    .related_booking_id
),

field(
  "Devolución de llamada",
  callbackRequested
),

field(
  "Seguimiento solicitado",
  lostPropertyCase
    .requested_follow_up,
  1000
)
      ]
    },

    {
      type:
        "section",

      fields: [
        field(
          "Recogida",
          lostPropertyCase
            .pickup_location,
          1000
        ),

        field(
          "Destino",
          lostPropertyCase
            .destination_location,
          1000
        ),

        field(
          "Cliente",
          lostPropertyCase
            .customer_name
        ),

        field(
          "Teléfono",
          customerPhone
        )
      ]
    },

    {
      type:
        "context",

      elements: [
        {
          type:
            "mrkdwn",

          text:
            `*Llamada:* ${
              slackSafe(
                lostPropertyCase
                  .call_id,
                200
              )
            } • El objeto aún no ha sido localizado salvo que el estado indique lo contrario.`
        }
      ]
    }
  ];

  const buttons = [];

  if (
    statusValue === "new"
  ) {
    buttons.push({
      type:
        "button",

      action_id:
        "lost_property_status_in_progress",

      text: {
        type:
          "plain_text",

        text:
          "Tomar caso",

        emoji:
          true
      },

      style:
        "primary",

      value:
        lostPropertyCase.id
    });
  }

  if (
    statusValue === "new" ||
    statusValue ===
      "in_progress"
  ) {
    buttons.push({
      type:
        "button",

      action_id:
        "lost_property_status_driver_contacted",

      text: {
        type:
          "plain_text",

        text:
          "Conductor contactado",

        emoji:
          true
      },

      value:
        lostPropertyCase.id
    });
  }

  if (
    statusValue === "new" ||
    statusValue ===
      "in_progress" ||
    statusValue ===
      "driver_contacted"
  ) {
    buttons.push({
      type:
        "button",

      action_id:
        "lost_property_status_found",

      text: {
        type:
          "plain_text",

        text:
          "Objeto encontrado",

        emoji:
          true
      },

      value:
        lostPropertyCase.id
    });

    buttons.push({
      type:
        "button",

      action_id:
        "lost_property_status_closed_not_found",

      text: {
        type:
          "plain_text",

        text:
          "Cerrar sin localizar",

        emoji:
          true
      },

      value:
        lostPropertyCase.id
    });
  }

  if (
    statusValue === "found"
  ) {
    buttons.push({
      type:
        "button",

      action_id:
        "lost_property_status_returned",

      text: {
        type:
          "plain_text",

        text:
          "Devuelto al cliente",

        emoji:
          true
      },

      style:
        "primary",

      value:
        lostPropertyCase.id
    });
  }

  if (
    buttons.length > 0
  ) {
    blocks.push({
      type:
        "actions",

      block_id:
        "lost_property_status_actions",

      elements:
        buttons
    });
  }

  return {
    text:
      `${lostPropertyCase.case_number}: ${
        lostPropertyCase
          .item_description ||
        "Nuevo objeto perdido"
      }`,

    blocks
  };
}

async function markLostPropertySlackSent({
  lostPropertyCaseId,
  slackStatus
}) {
  const nowIso =
    new Date()
      .toISOString();

  const supabase =
    getSupabaseAdmin();

  const {
    error
  } = await supabase
    .from(
      "lost_property_cases"
    )
    .update({
      slack_notification_sent:
        true,

      slack_status:
        slackStatus,

      updated_at:
        nowIso
    })
    .eq(
      "id",
      lostPropertyCaseId
    );

  if (error) {
    throw new Error(
      `Lost property Slack status update failed: ${error.message}`
    );
  }
}

async function sendLostPropertyToSlack({
  lostProperty,
  message
}) {
  if (
    !SLACK_COMPLAINT_WEBHOOK_URL
  ) {
    throw new Error(
      "Missing env var: SLACK_COMPLAINT_WEBHOOK_URL"
    );
  }

  const {
    created,
    record
  } =
    await createOrGetLostPropertyCase({
      lostProperty,
      message
    });

  if (
    !created &&
    record.slack_notification_sent
  ) {
    console.log(
      "[LOST PROPERTY] duplicate suppressed",
      {
        caseNumber:
          record.case_number,

        callId:
          record.call_id
      }
    );

    return {
      sent:
        false,

      deduplicated:
        true,

      status:
        record.slack_status ||
        200,

      caseRecord:
        record
    };
  }

  const payload =
    buildLostPropertySlackPayload(
      record
    );

  const response =
    await fetch(
      SLACK_COMPLAINT_WEBHOOK_URL,
      {
        method:
          "POST",

        headers: {
          "content-type":
            "application/json"
        },

        body:
          JSON.stringify(
            payload
          )
      }
    );

  const responseText =
    await response.text();

  if (!response.ok) {
    throw new Error(
      `Lost property Slack webhook failed with HTTP ${response.status}: ${responseText.slice(
        0,
        200
      )}`
    );
  }

  await markLostPropertySlackSent({
    lostPropertyCaseId:
      record.id,

    slackStatus:
      response.status
  });

  return {
    sent:
      true,

    deduplicated:
      false,

    status:
      response.status,

    caseRecord: {
      ...record,

      slack_notification_sent:
        true,

      slack_status:
        response.status
    }
  };
}

async function handleLostPropertySlackInteraction(
  payload
) {
  const action =
    payload?.actions?.[0];

  const statusByActionId = {
    lost_property_status_in_progress:
      "in_progress",

    lost_property_status_driver_contacted:
      "driver_contacted",

    lost_property_status_found:
      "found",

    lost_property_status_returned:
      "returned",

    lost_property_status_closed_not_found:
      "closed_not_found"
  };

  const nextStatus =
    statusByActionId[
      action?.action_id
    ];

  if (!nextStatus) {
    throw new Error(
      "Unsupported lost property Slack action"
    );
  }

  const lostPropertyCaseId =
    String(
      action?.value ||
      ""
    ).trim();

  if (
    !isValidComplaintCaseId(
      lostPropertyCaseId
    )
  ) {
    throw new Error(
      "Invalid lost property case ID"
    );
  }

  const slackUserId =
    String(
      payload?.user?.id ||
      ""
    )
      .trim()
      .slice(
        0,
        100
      );

  const slackUserName =
    String(
      payload?.user?.username ||
      payload?.user?.name ||
      payload?.user?.id ||
      "Slack user"
    )
      .trim()
      .slice(
        0,
        200
      );

  if (!slackUserId) {
    throw new Error(
      "Missing Slack user ID"
    );
  }

  const responseUrl =
    validateSlackResponseUrl(
      payload?.response_url
    );

  const nowIso =
    new Date()
      .toISOString();

  const update = {
    status:
      nextStatus,

    assigned_to_slack_user_id:
      slackUserId,

    assigned_to_slack_user_name:
      slackUserName,

    last_action_by_slack_user_id:
      slackUserId,

    last_action_by_slack_user_name:
      slackUserName,

    status_updated_at:
      nowIso,

    updated_at:
      nowIso
  };

  if (
    nextStatus === "found"
  ) {
    update.found_at =
      nowIso;
  }

  if (
    nextStatus === "returned"
  ) {
    update.returned_at =
      nowIso;

    update.closed_at =
      nowIso;
  }

  if (
    nextStatus ===
    "closed_not_found"
  ) {
    update.closed_at =
      nowIso;
  }

  const supabase =
    getSupabaseAdmin();

  const {
    data,
    error
  } = await supabase
    .from(
      "lost_property_cases"
    )
    .update(update)
    .eq(
      "id",
      lostPropertyCaseId
    )
    .select("*")
    .single();

  if (error) {
    throw new Error(
      `Lost property status update failed: ${error.message}`
    );
  }

  const updatedPayload =
    buildLostPropertySlackPayload(
      data
    );

  const slackResponse =
    await fetch(
      responseUrl,
      {
        method:
          "POST",

        headers: {
          "content-type":
            "application/json"
        },

        body:
          JSON.stringify({
            ...updatedPayload,

            replace_original:
              true
          })
      }
    );

  const responseText =
    await slackResponse.text();

  if (
    !slackResponse.ok
  ) {
    throw new Error(
      `Lost property Slack message update failed with HTTP ${slackResponse.status}: ${responseText.slice(
        0,
        200
      )}`
    );
  }

  console.log(
    "[LOST PROPERTY] status updated",
    {
      caseNumber:
        data.case_number,

      status:
        data.status,

      slackUserId
    }
  );
}

async function handleSlackInteraction(
  payload
) {
  const actionId =
    String(
      payload
        ?.actions?.[0]
        ?.action_id ||
      ""
    );

  if (
    actionId.startsWith(
      "lost_property_"
    )
  ) {
    return handleLostPropertySlackInteraction(
      payload
    );
  }

  if (
    actionId.startsWith(
      "complaint_"
    )
  ) {
    return handleComplaintSlackInteraction(
      payload
    );
  }

  throw new Error(
    "Unsupported Slack interaction"
  );
}
/**
 * =========================
 * ENV
 * =========================
 */
const PROBE_SECRET = String(process.env.PROBE_SECRET || "");
const VAPI_WEBHOOK_SECRET = String(
  process.env.VAPI_WEBHOOK_SECRET || ""
).trim();

const SLACK_COMPLAINT_WEBHOOK_URL = String(
  process.env.SLACK_COMPLAINT_WEBHOOK_URL || ""
).trim();

const SLACK_SIGNING_SECRET = String(
  process.env.SLACK_SIGNING_SECRET || ""
).trim();

const COMPLAINT_STRUCTURED_OUTPUT_NAME =
  "Quejas de clientes";
const LOST_PROPERTY_STRUCTURED_OUTPUT_NAME =
  "Objetos perdidos";
const SUPABASE_URL = String(
  process.env.SUPABASE_URL || ""
).replace(/\/+$/, "");

const SUPABASE_SERVICE_ROLE_KEY = String(
  process.env.SUPABASE_SERVICE_ROLE_KEY || ""
);

const MEMORY_ENABLED =
  String(process.env.MEMORY_ENABLED || "false").toLowerCase() === "true";

const BOOKING_INDEX_WRITE_ENABLED =
  String(
    process.env.BOOKING_INDEX_WRITE_ENABLED || "false"
  ).toLowerCase() === "true";

const BOOKING_INDEX_READ_ENABLED =
  String(
    process.env.BOOKING_INDEX_READ_ENABLED || "false"
  ).toLowerCase() === "true";
let supabaseAdmin = null;

function getSupabaseAdmin() {
  if (supabaseAdmin) {
    return supabaseAdmin;
  }

  if (!SUPABASE_URL) {
    throw new Error(
      "Missing env var: SUPABASE_URL"
    );
  }

  if (!SUPABASE_SERVICE_ROLE_KEY) {
    throw new Error(
      "Missing env var: SUPABASE_SERVICE_ROLE_KEY"
    );
  }

  supabaseAdmin = createClient(
    SUPABASE_URL,
    SUPABASE_SERVICE_ROLE_KEY,
    {
      auth: {
        persistSession: false,
        autoRefreshToken: false,
        detectSessionInUrl: false
      }
    }
  );

  return supabaseAdmin;
}

async function persistBookingIndex({
  customerPhone,
  orderId,
  vapiCallId = null,
  toolCallId = null,
  pickup = null
}) {
  if (!BOOKING_INDEX_WRITE_ENABLED) {
    return {
      attempted: false,
      saved: false
    };
  }

  if (!isLikelyE164(customerPhone)) {
    throw new Error(
      "Cannot persist booking_index: invalid customer phone"
    );
  }

  if (!orderId) {
    throw new Error(
      "Cannot persist booking_index: missing orderId"
    );
  }

  const nowIso =
    new Date().toISOString();

  const pickupLat =
    pickup?.lat != null &&
    Number.isFinite(
      Number(pickup.lat)
    )
      ? Number(pickup.lat)
      : null;

  const pickupLon =
    pickup?.lng != null &&
    Number.isFinite(
      Number(pickup.lng)
    )
      ? Number(pickup.lng)
      : null;

  const supabase =
    getSupabaseAdmin();

  const {
    error
  } = await supabase
    .from("booking_index")
    .upsert(
      {
        customer_phone_e164:
          String(customerPhone),

        order_id:
          String(orderId),

        vapi_call_id:
          vapiCallId || null,

        tool_call_id:
          toolCallId || null,

        pickup_lat:
          pickupLat,

        pickup_lon:
          pickupLon,

        status:
          "confirmed",

        source:
          "vapi_sarah",

        last_synced_at:
          nowIso,

        updated_at:
          nowIso
      },
      {
        onConflict: "order_id",
        ignoreDuplicates: false
      }
    );

  if (error) {
    throw new Error(
      `booking_index upsert failed: ${error.message}`
    );
  }

  return {
    attempted: true,
    saved: true
  };
}

const GOOGLE_MAPS_API_KEY = String(process.env.GOOGLE_MAPS_API_KEY || "");

const TAXICALLER_OFFICIAL_API_BASE_URL = String(
  process.env.TAXICALLER_OFFICIAL_API_BASE_URL || "https://api-rc.taxicaller.net"
);
const TAXICALLER_API_KEY = String(process.env.TAXICALLER_API_KEY || "");
const TAXICALLER_COMPANY_ID = Number(process.env.TAXICALLER_COMPANY_ID || 0);

const TAXICALLER_OFFICIAL_JWT_SUBJECT = String(process.env.TAXICALLER_OFFICIAL_JWT_SUBJECT || "*");
const TAXICALLER_OFFICIAL_JWT_TTL_SECONDS = Number(process.env.TAXICALLER_OFFICIAL_JWT_TTL_SECONDS || 900);

/**
 * =========================
 * HELPERS
 * =========================
 */
function requireEnv(name) {
  if (!process.env[name]) throw new Error(`Missing env var: ${name}`);
}

function requireOfficialEnv() {
  requireEnv("TAXICALLER_API_KEY");
  requireEnv("TAXICALLER_COMPANY_ID");
  if (!TAXICALLER_OFFICIAL_API_BASE_URL) throw new Error("Missing TAXICALLER_OFFICIAL_API_BASE_URL");
}

function joinUrl(base, path) {
  return `${String(base || "").replace(/\/+$/, "")}/${String(path || "").replace(/^\/+/, "")}`;
}

function maskPhone(s) {
  const str = String(s ?? "");
  return str.replace(/\d(?=\d{2})/g, "*");
}

function isLikelyE164(phone) {
  return /^\+\d{7,15}$/.test(String(phone || "").trim());
}

// Parse request body exactly once in a route.
// With express.text("*/*") it should be a string, but we also handle Buffer/other types defensively.
function parseBodyOnce(req) {
  // If some middleware already produced an object (rare here), accept it.
  if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) return req.body;

  const raw =
    typeof req.body === "string"
      ? req.body
      : Buffer.isBuffer(req.body)
        ? req.body.toString("utf8")
        : String(req.body || "");

  if (!raw) return {};

 // Log only the body length; never log phone numbers or addresses.
console.log("[parseBodyOnce] received", {
  len: raw.length
});

  // Remove BOM + leading control characters (0x00-0x1F)
  const cleanedPrefix = raw.replace(/^\uFEFF/, "").replace(/^[\u0000-\u001F]+/, "");

  // Find first JSON object start
  const i = cleanedPrefix.indexOf("{");
  if (i === -1) throw new Error("Body does not contain JSON object");

  let candidate = cleanedPrefix.slice(i).trim();

  // If JSON got wrapped in quotes, unwrap once.
  if (
    (candidate.startsWith('"') && candidate.endsWith('"')) ||
    (candidate.startsWith("'") && candidate.endsWith("'"))
  ) {
    candidate = candidate.slice(1, -1);
  }

  return JSON.parse(candidate);
}

function extractVapiToolCall(body) {
  const toolCall =
    body?.message?.toolCallList?.[0] ||
    body?.message?.toolCalls?.[0] ||
    body?.toolCallList?.[0] ||
    body?.toolCalls?.[0] ||
    null;

  const toolCallId =
    toolCall?.id || null;

  const argsRaw =
    toolCall?.function?.arguments;

  let args = {};

  if (
    argsRaw &&
    typeof argsRaw === "object"
  ) {
    args = argsRaw;
  } else if (
    typeof argsRaw === "string"
  ) {
    const cleaned = argsRaw
      .replace(/^\uFEFF/, "")
      .trim();

    if (cleaned) {
      args = JSON.parse(cleaned);
    }
  }

  return {
    toolCallId,
    args
  };
}

function sendVapiOrSimple(
  res,
  toolCallId,
  payload,
  status = 200
) {
  if (toolCallId) {
    const result =
      typeof payload === "string"
        ? payload
        : JSON.stringify(payload);

    return res.status(status).json({
      results: [
        {
          toolCallId,
          result
        }
      ]
    });
  }

  return res
    .status(status)
    .json(payload);
}

function requireProbeSecret(
  req,
  res,
  next
) {
  const expected = String(
    PROBE_SECRET || ""
  ).trim();

  if (!expected) {
    return res.status(500).json({
      ok: false,
      error: "Missing env var: PROBE_SECRET"
    });
  }

  // Accept the custom Vapi header or standard Authorization header.
  // Also tolerate an optional Bearer prefix without weakening validation.
  const xProbeSecret = String(
    req.header("x-probe-secret") || ""
  ).trim();

  const authorization = String(
    req.header("authorization") || ""
  ).trim();

  const rawCredential =
    xProbeSecret || authorization;

  const received = rawCredential
    .replace(/^Bearer\s+/i, "")
    .trim();

  const expectedBuffer = Buffer.from(
    expected,
    "utf8"
  );

  const receivedBuffer = Buffer.from(
    received,
    "utf8"
  );

  const valid =
  expectedBuffer.length === receivedBuffer.length &&
  timingSafeEqual(
    expectedBuffer,
    receivedBuffer
  );

  if (!valid) {
    // Safe diagnostics: logs only header presence, never its value.
    console.warn("[requireProbeSecret] Unauthorized", {
      hasXProbeSecret: Boolean(xProbeSecret),
      hasAuthorization: Boolean(authorization),
      xProbeHasBearerPrefix: /^Bearer\s+/i.test(xProbeSecret),
      authorizationHasBearerPrefix: /^Bearer\s+/i.test(authorization)
    });

    return res.status(401).json({
      ok: false,
      error: "Unauthorized"
    });
  }

  return next();
}
/**
 * =========================
 * GOOGLE MAPS: GEOCODE + DIRECTIONS
 * =========================
 */
async function geocode(address) {
  requireEnv("GOOGLE_MAPS_API_KEY");

  const url =
    "https://maps.googleapis.com/maps/api/geocode/json?" +
    new URLSearchParams({ address, key: GOOGLE_MAPS_API_KEY }).toString();

  const res = await fetch(url);
  const data = await res.json();

  if (data.status !== "OK" || !data.results?.[0]) {
    throw new Error(
  `Geocode failed: ${data.status}`
);
  }

  const loc = data.results[0].geometry.location;
  const formatted = data.results[0].formatted_address;

  return { lat: loc.lat, lon: loc.lng, text: formatted };
}

// TaxiCaller wants [lonE6, latE6] where lon/lat are multiplied by 1e6 and rounded
function toE6([lon, lat]) {
  return [Math.round(lon * 1e6), Math.round(lat * 1e6)];
}

async function directions(from, to) {
  requireEnv("GOOGLE_MAPS_API_KEY");

  const url =
    "https://maps.googleapis.com/maps/api/directions/json?" +
    new URLSearchParams({
      origin: `${from.lat},${from.lon}`,
      destination: `${to.lat},${to.lon}`,
      key: GOOGLE_MAPS_API_KEY
    }).toString();

  const res = await fetch(url);
  const data = await res.json();

  if (data.status !== "OK" || !data.routes?.[0]?.legs?.[0]) {
    throw new Error(`Directions failed: ${data.status}`);
  }

  const leg = data.routes[0].legs[0];

  const dist = leg.distance.value; // meters
  const edur = leg.duration.value; // seconds

  // Flattened E6 points: [lonE6, latE6, lonE6, latE6, ...]
  const pts = [];
  for (const step of leg.steps || []) {
    pts.push(...toE6([step.start_location.lng, step.start_location.lat]));
  }
  pts.push(...toE6([leg.end_location.lng, leg.end_location.lat]));

  return { dist, edur, pts };
}

/**
 * =========================
 * OFFICIAL JWT (GET /api/v1/jwt/for-key)
 * =========================
 */
const OFFICIAL_JWT_RENEW_EARLY_SECONDS = 120;
let officialJwtCache = { token: null, expiresAtMs: 0 };

const lastOrderByPhone = new Map(); // phone -> { orderId, createdAtMs }
const LAST_ORDER_TTL_MS = 60 * 60 * 1000; // 60 minutes
const SCHEDULED_BOOKING_TIME_ZONE =
  "America/New_York";

const MIN_SCHEDULE_NOTICE_MS =
  15 * 60 * 1000;

const MAX_SCHEDULE_ADVANCE_MS =
  365 * 24 * 60 * 60 * 1000;

function parseScheduledBookingTime({
  scheduledAt,
  timeZone
}) {
  const raw =
    String(
      scheduledAt || ""
    ).trim();

  const zone =
    String(
      timeZone || ""
    ).trim();

  if (
    zone !==
    SCHEDULED_BOOKING_TIME_ZONE
  ) {
    throw new Error(
      "timezone must be America/New_York"
    );
  }

  /*
   * Require an explicit UTC offset or Z.
   * Examples:
   * 2026-12-20T09:30:00-05:00
   * 2026-07-20T09:30:00-04:00
   * 2026-12-20T14:30:00Z
   */
  const isoWithOffset =
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,3})?)?(?:Z|[+-]\d{2}:\d{2})$/;

  if (
    !isoWithOffset.test(raw)
  ) {
    throw new Error(
      "scheduled_at must be ISO 8601 with an explicit UTC offset"
    );
  }

  const scheduledAtMs =
    Date.parse(raw);

  if (
    !Number.isFinite(
      scheduledAtMs
    )
  ) {
    throw new Error(
      "scheduled_at is invalid"
    );
  }

  const delayMs =
    scheduledAtMs -
    Date.now();

  if (
    delayMs <
    MIN_SCHEDULE_NOTICE_MS
  ) {
    throw new Error(
      "Scheduled bookings require at least 15 minutes notice"
    );
  }

  if (
    delayMs >
    MAX_SCHEDULE_ADVANCE_MS
  ) {
    throw new Error(
      "Scheduled bookings cannot be more than 365 days in advance"
    );
  }

  return {
    scheduledAtIso:
      new Date(
        scheduledAtMs
      ).toISOString(),

    scheduledUnixSeconds:
      Math.floor(
        scheduledAtMs / 1000
      )
  };
}

async function getRecentBookingFromIndex(
  customerPhone
) {
  if (!BOOKING_INDEX_READ_ENABLED) {
    return null;
  }

  const phone =
    String(customerPhone || "").trim();

  if (!isLikelyE164(phone)) {
    return null;
  }

  const minimumCreatedAt =
    new Date(
      Date.now() - LAST_ORDER_TTL_MS
    ).toISOString();

  const supabase =
    getSupabaseAdmin();

  const {
    data,
    error
  } = await supabase
    .from("booking_index")
    .select(
      [
        "order_id",
        "pickup_lat",
        "pickup_lon",
        "created_at",
        "status"
      ].join(",")
    )
    .eq(
  "customer_phone_e164",
  phone
)
.eq(
  "booking_type",
  "immediate"
)
.neq(
  "status",
  "cancelled"
)
.gte(
  "created_at",
  minimumCreatedAt
)
    .order(
      "created_at",
      {
        ascending: false
      }
    )
    .limit(1)
    .maybeSingle();

  if (error) {
    throw new Error(
      `booking_index lookup failed: ${error.message}`
    );
  }

  if (!data?.order_id) {
    return null;
  }

  const createdAtMs =
    Date.parse(data.created_at);

  if (!Number.isFinite(createdAtMs)) {
    throw new Error(
      "booking_index returned an invalid created_at"
    );
  }

  const hasPickup =
    data.pickup_lat != null &&
    data.pickup_lon != null &&
    Number.isFinite(
      Number(data.pickup_lat)
    ) &&
    Number.isFinite(
      Number(data.pickup_lon)
    );

  const record = {
    orderId:
      String(data.order_id),

    createdAtMs,

    pickup:
      hasPickup
        ? {
            lat:
              Number(
                data.pickup_lat
              ),

            lng:
              Number(
                data.pickup_lon
              )
          }
        : null,

    persistedStatus:
      data.status || null
  };

  lastOrderByPhone.set(
    phone,
    record
  );

  console.log(
    "[BOOKING INDEX] recovered",
    {
      phone:
        maskPhone(phone),

      orderId:
        record.orderId,

      hasPickup,

      status:
        record.persistedStatus
    }
  );

  return record;
}

async function resolveRecentBookingByPhone(
  customerPhone
) {
  const phone =
    String(customerPhone || "").trim();

  if (!isLikelyE164(phone)) {
    return null;
  }

  const cached =
    lastOrderByPhone.get(phone);

  if (cached?.orderId) {
    const ageMs =
      Date.now() -
      Number(cached.createdAtMs || 0);

    if (
      Number.isFinite(ageMs) &&
      ageMs >= 0 &&
      ageMs <= LAST_ORDER_TTL_MS
    ) {
      return cached;
    }

    lastOrderByPhone.delete(phone);
  }

  return getRecentBookingFromIndex(
    phone
  );
}
function clampTtl(ttl) {
  const n = Number(ttl);

  if (!Number.isFinite(n)) {
    return 900;
  }

  return Math.max(60, Math.min(900, n));
}

async function generateOfficialTaxiCallerJwt({
  sub = TAXICALLER_OFFICIAL_JWT_SUBJECT,
  ttlSeconds = TAXICALLER_OFFICIAL_JWT_TTL_SECONDS
} = {}) {
  requireOfficialEnv();

  const ttl = clampTtl(ttlSeconds);
  const key = String(TAXICALLER_API_KEY || "").trim();

  const base = joinUrl(
    TAXICALLER_OFFICIAL_API_BASE_URL,
    "/api/v1/jwt/for-key"
  );

  const qs = new URLSearchParams({
    key,
    sub,
    ttl: String(ttl)
  }).toString();

  const url = `${base}?${qs}`;

  // Never log the API key or the complete request URL.
  console.log("[OFFICIAL JWT] request", {
    method: "GET",
    endpoint: base,
    sub,
    ttl
  });

  const response = await fetch(url, {
    method: "GET"
  });

  const contentType = response.headers.get("content-type") || "";
  const text = await response.text();

  if (!response.ok) {
    let providerMessage = null;
    let providerRetcode = null;

    try {
      const errorData = JSON.parse(text);
      providerMessage =
        typeof errorData?.message === "string"
          ? errorData.message
          : null;
      providerRetcode =
        errorData?.retcode !== undefined
          ? errorData.retcode
          : null;
    } catch {
      // Do not log or expose the raw provider response.
    }

    console.error("[OFFICIAL JWT] failed", {
      status: response.status,
      contentType,
      providerMessage,
      providerRetcode
    });

    throw new Error(
      `Official JWT error ${response.status}${
        providerMessage ? `: ${providerMessage}` : ""
      }`
    );
  }

  console.log("[OFFICIAL JWT] response", {
    status: response.status,
    ok: response.ok,
    contentType
  });

  let data;

  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("Official JWT returned an invalid JSON response");
  }

  const token =
    typeof data?.token === "string"
      ? data.token.trim()
      : "";

  if (!token) {
    throw new Error("Official JWT response did not include a valid token");
  }

  officialJwtCache.token = token;
  officialJwtCache.expiresAtMs = Date.now() + ttl * 1000;

  console.log("[OFFICIAL JWT] generated", {
    expiresInSeconds: ttl
  });

  return token;
}

async function getOfficialTaxiCallerJwt() {
  const now = Date.now();

  const renewAtMs =
    officialJwtCache.expiresAtMs -
    OFFICIAL_JWT_RENEW_EARLY_SECONDS * 1000;

  if (
    officialJwtCache.token &&
    now < renewAtMs
  ) {
    return officialJwtCache.token;
  }

  return generateOfficialTaxiCallerJwt({
    sub: TAXICALLER_OFFICIAL_JWT_SUBJECT,
    ttlSeconds: TAXICALLER_OFFICIAL_JWT_TTL_SECONDS
  });
}
async function getLiveTaxiCallerOrderState({
  orderId,
  jwt
}) {
  if (!orderId) {
    throw new Error(
      "Missing TaxiCaller order ID"
    );
  }

  if (!jwt) {
    throw new Error(
      "Missing TaxiCaller JWT"
    );
  }

  const url =
    joinUrl(
      TAXICALLER_OFFICIAL_API_BASE_URL,
      `/api/v1/booker/order/${encodeURIComponent(
        orderId
      )}/status`
    );

  const response =
    await fetch(
      url,
      {
        method: "GET",

        headers: {
          accept:
            "application/json",

          authorization:
            `Bearer ${jwt}`
        }
      }
    );

  const text =
    await response.text();

  let data = {};

  if (text) {
    try {
      data =
        JSON.parse(text);
    } catch {
      throw new Error(
        "TaxiCaller returned invalid status JSON"
      );
    }
  }

  if (!response.ok) {
    const providerErrors =
      Array.isArray(
        data?.errors
      )
        ? data.errors
        : [];

    const inaccessible =
      providerErrors.some(
        (providerError) =>
          String(
            providerError?.err_msg ||
            ""
          )
            .toLowerCase()
            .includes(
              "not allowed to access order"
            )
      );

    if (inaccessible) {
      return {
        live_verified:
          true,

        active:
          false,

        state:
          "not_accessible",

        order_id:
          String(orderId)
      };
    }

    throw new Error(
      `TaxiCaller live status failed with HTTP ${response.status}`
    );
  }

  const orderStatus =
    data?.order_status ||
    data;

  const jobState =
    String(
      orderStatus?.job?.state ||
      ""
    )
      .trim()
      .toLowerCase();

  const inactiveStates =
    new Set([
      "cancelled",
      "canceled",
      "deleted",
      "completed",
      "finished",
      "closed"
    ]);

  return {
    live_verified:
      true,

    active:
      !inactiveStates.has(
        jobState
      ),

    state:
      jobState ||
      "available",

    order_id:
      String(orderId)
  };
}
async function cancelTaxiCallerOrderOfficial({
  orderId,
  jwt,
  reason = ""
}) {
  if (!orderId) {
    throw new Error(
      "Missing TaxiCaller order ID"
    );
  }

  if (!jwt) {
    throw new Error(
      "Missing TaxiCaller JWT"
    );
  }

  const url =
    joinUrl(
      TAXICALLER_OFFICIAL_API_BASE_URL,
      `/api/v1/booker/order/${encodeURIComponent(
        orderId
      )}/cancel`
    );

  console.log(
    "[OFFICIAL CANCEL] request",
    {
      orderId:
        String(orderId),

      hasReason:
        Boolean(
          String(reason || "")
            .trim()
        )
    }
  );

  const response =
    await fetch(
      url,
      {
        method: "POST",

        headers: {
          "content-type":
            "application/json",

          accept:
            "application/json",

          authorization:
            `Bearer ${jwt}`
        },

        body:
          JSON.stringify({
            reason:
              String(
                reason || ""
              )
                .trim()
                .slice(
                  0,
                  500
                )
          })
      }
    );

  const text =
    await response.text();

  let data = {};

  if (text) {
    try {
      data =
        JSON.parse(text);
    } catch {
      throw new Error(
        "TaxiCaller returned invalid cancellation JSON"
      );
    }
  }

  if (!response.ok) {
    const providerErrors =
      Array.isArray(
        data?.errors
      )
        ? data.errors
        : [];

    const alreadyInaccessible =
      providerErrors.some(
        (providerError) =>
          String(
            providerError?.err_msg ||
            ""
          )
            .toLowerCase()
            .includes(
              "not allowed to access order"
            )
      );

    /*
     * An inaccessible order is already absent
     * from the active TaxiCaller view.
     * Treat cancellation as idempotently complete.
     */
    if (alreadyInaccessible) {
      return {
        success:
          true,

        cancelled:
          false,

        already_inactive:
          true,

        order_id:
          String(orderId)
      };
    }

    throw new Error(
      `TaxiCaller cancellation failed with HTTP ${response.status}`
    );
  }

  console.log(
    "[OFFICIAL CANCEL] completed",
    {
      orderId:
        String(orderId)
    }
  );

  return {
    success:
      true,

    cancelled:
      true,

    already_inactive:
      false,

    order_id:
      String(orderId)
  };
}
/**
 * =========================
 * OFFICIAL AUTO ASSIGN
 * =========================
 */
async function autoAssignBookerOrderOfficial({ orderId, jwt }) {
  if (!orderId) {
    throw new Error("Missing orderId for TaxiCaller Auto Dispatch");
  }

  if (!jwt) {
    throw new Error("Missing JWT for TaxiCaller Auto Dispatch");
  }

  const url = joinUrl(
    TAXICALLER_OFFICIAL_API_BASE_URL,
    `/api/v1/booker/order/${encodeURIComponent(orderId)}/assign`
  );

  console.log("[OFFICIAL ASSIGN] request", {
    method: "POST",
    endpoint: url,
    orderId: String(orderId),
    vehicleId: 0,
    autoAssign: true
  });

  const response = await fetch(url, {
    method: "POST",
    headers: {
      accept: "application/json",
      "content-type": "application/json",
      authorization: `Bearer ${jwt}`
    },
    body: JSON.stringify({
      vehicle_id: 0,
      auto_assign: true
    })
  });

  const contentType = response.headers.get("content-type") || "";
  const text = await response.text();

  let data = {};

  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { invalidJsonResponse: true };
    }
  }

  console.log("[OFFICIAL ASSIGN] response", {
    status: response.status,
    ok: response.ok,
    contentType,
    orderId: String(orderId)
  });

  if (!response.ok) {
    const providerMessage =
      typeof data?.message === "string" ? data.message : null;

    throw new Error(
      `TaxiCaller Auto Dispatch error ${response.status}${
        providerMessage ? `: ${providerMessage}` : ""
      }`
    );
  }

  return data;
}
/**
 * =========================
 * BOOKER PAYLOAD + CREATE ORDER
 * =========================
 */
function buildOfficialBookerOrderPayload({ pickup, dropoff, customerPhone, notes = "" }) {
  const pickupCoords = toE6([pickup.lon, pickup.lat]); // [lonE6, latE6]
  const dropoffCoords = toE6([dropoff.lon, dropoff.lat]);

  return {
    order: {
      company_id: TAXICALLER_COMPANY_ID,
      provider_id: 0,
      items: [
        {
          "@type": "passengers",
          seq: 0,
          passenger: {
            name: "Sarah Johnson",
            phone: customerPhone,
            email: ""
          },
          client_id: 0,
          account: { id: 0, extra: null },
          require: { seats: 1, wc: 0, bags: 0 },
          pay_info: [{ "@t": 0, data: null }]
        }
      ],
      route: {
        nodes: [
          {
            actions: [{ "@type": "client_action", item_seq: 0, action: "in" }],
            location: { name: pickup.text, coords: pickupCoords },
            times: { arrive: { target: 0, latest: 0 } },
            info: { all: String(notes || "") },
            seq: 0
          },
          {
            actions: [{ "@type": "client_action", item_seq: 0, action: "out" }],
            location: { name: dropoff.text, coords: dropoffCoords },
            times: null,
            info: {},
            seq: 1
          }
        ],
        legs: [
          {
            meta: { dist: 0, est_dur: 0 },
            pts: [],
            from_seq: 0,
            to_seq: 1
          }
        ],
        meta: { dist: 0, est_dur: 0 }
      }
    }
  };
}

async function createBookerOrderOfficial({ pickup_address, destination_address, customer_phone, notes = "" }) {
  requireOfficialEnv();
  requireEnv("GOOGLE_MAPS_API_KEY");

  const phone = String(customer_phone || "").trim();
  if (!isLikelyE164(phone)) {
    return { success: false, error: "customer_phone must be E.164 like +15709290722" };
  }

  const pickupAddress = String(pickup_address || "").trim();
  const dropoffAddress = String(destination_address || "").trim();

  if (!pickupAddress || !dropoffAddress) {
    return { success: false, error: "Missing pickup_address or destination_address" };
  }

  console.log("[OFFICIAL] geocoding pickup...");
  const from = await geocode(pickupAddress);

  console.log("[OFFICIAL] geocoding dropoff...");
  const to = await geocode(dropoffAddress);

  console.log("[OFFICIAL] directions...");
  const r = await directions(from, to);

  const jwt = await getOfficialTaxiCallerJwt();

  const payload = buildOfficialBookerOrderPayload({
    pickup: from,
    dropoff: to,
    customerPhone: phone,
    notes
  });

  // Inject route data
  payload.order.route.meta.dist = r.dist;
  payload.order.route.meta.est_dur = r.edur;

  payload.order.route.legs[0].meta.dist = r.dist;
  payload.order.route.legs[0].meta.est_dur = r.edur;
  payload.order.route.legs[0].pts = r.pts;

  const url = joinUrl(TAXICALLER_OFFICIAL_API_BASE_URL, "/api/v1/booker/order");

  console.log(
  "[OFFICIAL BOOKER] request",
  {
    method:
      "POST",

    endpoint:
      url,

    customer_phone:
      maskPhone(phone),

    companyId:
      TAXICALLER_COMPANY_ID,

    routeDistanceMeters:
      r.dist,

    routeDurationSeconds:
      r.edur
  }
);

  const res = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json",
      authorization: `Bearer ${jwt}`
    },
    body: JSON.stringify(payload)
  });

  const text = await res.text();

  console.log(
  "[OFFICIAL BOOKER] response",
  {
    status:
      res.status,

    ok:
      res.ok
  }
);

  let data;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }

  if (!res.ok) {
  return {
    success: false,
    error:
      `Booker order error ${res.status}`
  };
}

  const bookingId = data?.order?.order_id ?? null;

  if (!bookingId) {
  return {
    success: false,
    error:
      "TaxiCaller response did not include order_id"
  };
}

  try {
    const assignment = await autoAssignBookerOrderOfficial({
      orderId: bookingId,
      jwt
    });

    console.log("[OFFICIAL BOOKER] Auto Dispatch started", {
      orderId: String(bookingId)
    });

    return {
  success: true,

  booking_id:
    String(bookingId),

  auto_dispatch_started:
    true,

  dispatch_status:
    "assignment_requested",

  eta_minutes:
    null,

  assignment_received:
    Boolean(assignment)
};
  } catch (error) {
    console.error(
      "[OFFICIAL ASSIGN] booking created but Auto Dispatch failed",
      {
        orderId: String(bookingId),
        message: String(error?.message || error)
      }
    );

    // La reserva ya fue creada. No se debe volver a crear porque
    // podría generar un viaje duplicado.
    return {
  success: true,

  booking_id:
    String(bookingId),

  auto_dispatch_started:
    false,

  dispatch_status:
    "booking_created_assignment_pending",

  eta_minutes:
    null,

  warning:
    String(
      error?.message ||
      error
    )
};
  }
}
async function createScheduledBookerOrderOfficial({
  pickup_address,
  destination_address,
  customer_phone,
  scheduledUnixSeconds,
  notes = ""
}) {
  requireOfficialEnv();
  requireEnv(
    "GOOGLE_MAPS_API_KEY"
  );

  const phone =
    String(
      customer_phone || ""
    ).trim();

  if (
    !isLikelyE164(phone)
  ) {
    return {
      success: false,
      error:
        "customer_phone must be E.164"
    };
  }

  const pickupAddress =
    String(
      pickup_address || ""
    ).trim();

  const destinationAddress =
    String(
      destination_address || ""
    ).trim();

  if (
    !pickupAddress ||
    !destinationAddress
  ) {
    return {
      success: false,
      error:
        "Missing pickup_address or destination_address"
    };
  }

  const [
    pickup,
    destination
  ] = await Promise.all([
    geocode(pickupAddress),
    geocode(destinationAddress)
  ]);

  const route =
    await directions(
      pickup,
      destination
    );

  const jwt =
    await getOfficialTaxiCallerJwt();

  const payload =
    buildOfficialBookerOrderPayload({
      pickup,
      dropoff:
        destination,
      customerPhone:
        phone,
      notes
    });

  /*
   * TaxiCaller uses Unix seconds for
   * the scheduled pickup target.
   */
  payload.order.route.nodes[0]
    .times.arrive.target =
      scheduledUnixSeconds;

  payload.order.route.nodes[0]
    .times.arrive.latest = 0;

  payload.order.route.meta.dist =
    route.dist;

  payload.order.route.meta.est_dur =
    route.edur;

  payload.order.route.legs[0]
    .meta.dist =
      route.dist;

  payload.order.route.legs[0]
    .meta.est_dur =
      route.edur;

  payload.order.route.legs[0].pts =
    route.pts;

  const url = joinUrl(
    TAXICALLER_OFFICIAL_API_BASE_URL,
    "/api/v1/booker/order"
  );

  console.log(
    "[SCHEDULED BOOKER] request",
    {
      method:
        "POST",

      endpoint:
        url,

      customer_phone:
        maskPhone(phone),

      companyId:
        TAXICALLER_COMPANY_ID,

      scheduledUnixSeconds,

      routeDistanceMeters:
        route.dist,

      routeDurationSeconds:
        route.edur
    }
  );

  const response =
    await fetch(
      url,
      {
        method: "POST",

        headers: {
          "content-type":
            "application/json",

          accept:
            "application/json",

          authorization:
            `Bearer ${jwt}`
        },

        body:
          JSON.stringify(
            payload
          )
      }
    );

  const text =
    await response.text();

  console.log(
    "[SCHEDULED BOOKER] response",
    {
      status:
        response.status,

      ok:
        response.ok
    }
  );

  let data;

  try {
    data =
      JSON.parse(text);
  } catch {
    data = {};
  }

  if (!response.ok) {
    return {
      success: false,
      error:
        `Scheduled Booker order error ${response.status}`
    };
  }

  const bookingId =
    data?.order?.order_id ??
    null;

  if (!bookingId) {
    return {
      success: false,
      error:
        "TaxiCaller response did not include order_id"
    };
  }

  /*
   * Do not call Auto Dispatch here.
   * This is a future reservation.
   */
  return {
    success: true,

    booking_id:
      String(bookingId),

    pickup: {
      lat:
        pickup.lat,

      lng:
        pickup.lon
    },

    auto_dispatch_started:
      false,

    dispatch_status:
      "scheduled_pending_dispatch",

    eta_minutes:
      null
  };
}
/**
 * =========================
 * ROUTES
 * =========================
 */
app.get(
  "/memory-health",
  requireProbeSecret,
  async (_req, res) => {
    try {
      const supabase = getSupabaseAdmin();

      const { count, error } = await supabase
        .from("customers")
        .select("id", {
          count: "exact",
          head: true
        });

      if (error) {
        throw error;
      }

      return res.status(200).json({
        ok: true,
        configured: true,
        enabled: MEMORY_ENABLED,
        customerCount: count ?? 0
      });
    } catch (error) {
      console.error("[MEMORY HEALTH] failed", {
        message: String(error?.message || error)
      });

      return res.status(503).json({
        ok: false,
        configured: Boolean(
          SUPABASE_URL && SUPABASE_SERVICE_ROLE_KEY
        ),
        enabled: MEMORY_ENABLED,
        error: "Supabase memory unavailable"
      });
    }
  }
);
app.get("/routes-check", (_req, res) => {
  return res.status(200).json({
    ok: true,

    features: {
  bookingIndexWriteEnabled:
    BOOKING_INDEX_WRITE_ENABLED,

  bookingIndexReadEnabled:
    BOOKING_INDEX_READ_ENABLED
},
    
    routes: [
  "/routes-check",
  "/memory-health",
  "/customer-memory",
  "/taxicaller/official-jwt-check",
  "/create-booking",
  "/create-scheduled-booking",
  "/create-recurring-scheduled-bookings",
  "/current-eastern-time",
  "/list-upcoming-bookings",
  "/cancel-upcoming-bookings",
  "/cancel-booking",
  "/slack/interactions",
  "/vapi/end-of-call"
]
  });
});

app.get(
  "/taxicaller/official-jwt-check",
  requireProbeSecret,
  async (_req, res) => {
    try {
      const token = await getOfficialTaxiCallerJwt();

      return res.status(200).json({
        ok: true,
        hasToken: Boolean(token),
        expiresAtMs: officialJwtCache.expiresAtMs
      });
    } catch (e) {
      console.error("[OFFICIAL JWT CHECK] failed", {
        message: String(e?.message || e)
      });

      return res.status(503).json({
        ok: false,
        error: "TaxiCaller JWT service unavailable"
      });
    }
  }
);
/**
 * =========================
 * /create-booking
 * =========================
 * Accepts:
 * - Direct JSON: { pickup_address, destination_address, customer_phone, notes? }
 * - Vapi tool-calls payload
 *
 * Returns:
 * - Vapi wrapper when toolCallId exists: { results: [{ toolCallId, result: ... }] }
 */
app.post("/create-booking", async (req, res) => {
  let body;

  try {
    body = parseBodyOnce(req);
  } catch (error) {
    return res.status(400).json({
      ok: false,
      error: "INVALID_JSON_BODY",
      message: String(error?.message || error)
    });
  }

  const { toolCallId, args } = extractVapiToolCall(body);
  const input = toolCallId ? args : body;

  const pickup_address = String(
    input?.pickup_address || ""
  ).trim();

  // Compatibilidad con los dos nombres usados por las herramientas.
  const destination_address = String(
    input?.destination_address ||
    input?.dropoff_address ||
    ""
  ).trim();

  const customer_phone = String(
    input?.customer_phone ||
    input?.caller_phone ||
    ""
  ).trim();

  const notes =
    input?.notes != null
      ? String(input.notes)
      : "";

  const vapiCallId = String(
    body?.message?.call?.id ||
    input?.vapi_call_id ||
    ""
  ).trim();

  console.log(
  "[/create-booking] input",
  {
    hasPickupAddress:
      Boolean(
        pickup_address
      ),

    hasDestinationAddress:
      Boolean(
        destination_address
      ),

    customer_phone:
      maskPhone(
        customer_phone
      ),

    notesLen:
      notes.length,

    hasToolCallId:
      Boolean(
        toolCallId
      )
  }
);

  let result;

  try {
    result = await createBookerOrderOfficial({
      pickup_address,
      destination_address,
      customer_phone,
      notes
    });
  } catch (error) {
    console.error("[create-booking] failed", {
      message: String(error?.message || error)
    });

    result = {
      success: false,
      error: "Booking service unavailable"
    };
  }

  if (result.success) {
    console.log(
      "[create-booking] booking_id",
      result.booking_id
    );

    const phoneKey = customer_phone;
    let pickupGeo = null;

    /*
     * Mantener la última reservación en memoria permite que las
     * rutas actuales de ETA, estado y seguimiento sigan funcionando.
     */
    if (phoneKey) {
      try {
        pickupGeo = await geocodeAddress(
          pickup_address
        );
      } catch (error) {
        console.warn(
          "[create-booking] geocode pickup failed",
          String(error?.message || error)
        );
      }

      const pickup = pickupGeo
        ? {
            lat: pickupGeo.lat,
            lng: pickupGeo.lng
          }
        : null;

      lastOrderByPhone.set(phoneKey, {
        orderId: result.booking_id,
        createdAtMs: Date.now(),
        pickup
      });

      if (BOOKING_INDEX_WRITE_ENABLED) {
  void persistBookingIndex({
    customerPhone:
      customer_phone,

    orderId:
      result.booking_id,

    vapiCallId:
      vapiCallId || null,

    toolCallId:
      toolCallId || null,

    pickup
  })
    .then(() => {
      console.log(
        "[BOOKING INDEX] saved",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          orderId:
            String(
              result.booking_id
            ),

          hasVapiCallId:
            Boolean(
              vapiCallId
            ),

          hasToolCallId:
            Boolean(
              toolCallId
            ),

          hasPickup:
            Boolean(
              pickup
            )
        }
      );
    })
    .catch((error) => {
      /*
       * TaxiCaller already created the booking.
       * A database failure must never cause another booking attempt.
       */
      console.error(
        "[BOOKING INDEX] save failed",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          orderId:
            String(
              result.booking_id
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );
    });
}
      console.log(
        "[create-booking] saved lastOrderByPhone",
        {
          phone: maskPhone(phoneKey),
          orderId: result.booking_id,
          hasPickup: Boolean(pickup)
        }
      );
    }

    /*
     * Guardar únicamente después de que TaxiCaller haya confirmado
     * la creación de la reservación.
     *
     * Mientras MEMORY_ENABLED=false, este bloque no se ejecutará.
     */
    if (MEMORY_ENABLED) {
      try {
        if (!pickupGeo) {
          pickupGeo = await geocodeAddress(
            pickup_address
          );
        }

        const destinationGeo =
          await geocodeAddress(destination_address);

        const supabase = getSupabaseAdmin();

        const {
          data: memoryData,
          error: memoryError
        } = await supabase.rpc(
          "record_confirmed_trip",
          {
            p_phone_e164: customer_phone,
            p_pickup_address:
              pickupGeo.formattedAddress,
            p_pickup_lat:
              pickupGeo.lat,
            p_pickup_lon:
              pickupGeo.lng,
            p_destination_address:
              destinationGeo.formattedAddress,
            p_destination_lat:
              destinationGeo.lat,
            p_destination_lon:
              destinationGeo.lng,
            p_external_booking_id:
              String(result.booking_id),
            p_vapi_call_id:
              vapiCallId || null
          }
        );

        if (memoryError) {
          throw new Error(
            `Supabase RPC failed: ${memoryError.message}`
          );
        }

        result.memory_saved = true;

        console.log("[MEMORY] confirmed trip saved", {
          phone: maskPhone(customer_phone),
          bookingId: result.booking_id,
          duplicate: Boolean(
            memoryData?.duplicate
          )
        });
      } catch (error) {
        /*
         * La reserva ya existe en TaxiCaller. Un error al guardar
         * memoria nunca debe convertirla en fallida ni provocar
         * un nuevo intento que pudiera duplicar el viaje.
         */
        result.memory_saved = false;

        console.error("[MEMORY] save failed", {
          phone: maskPhone(customer_phone),
          bookingId: result.booking_id,
          message: String(
            error?.message || error
          )
        });
      }
    }
  }

  return sendVapiOrSimple(
    res,
    toolCallId,
    result,
    200
  );
});
/**
 * =========================
 * /create-scheduled-booking
 * =========================
 * Creates a future TaxiCaller booking.
 *
 * Required:
 * - pickup_address
 * - destination_address
 * - customer_phone
 * - scheduled_at
 *
 * Optional:
 * - timezone
 * - notes
 */
app.post(
  "/create-scheduled-booking",
  async (req, res) => {
    let body;

    try {
      body =
        parseBodyOnce(req);
    } catch (error) {
      return res
        .status(400)
        .json({
          ok: false,
          error:
            "INVALID_JSON_BODY",
          message:
            String(
              error?.message ||
              error
            )
        });
    }

    const {
      toolCallId,
      args
    } = extractVapiToolCall(
      body
    );

    const input =
      toolCallId
        ? args
        : body;

    const pickup_address =
      String(
        input?.pickup_address ||
        ""
      ).trim();

    const destination_address =
      String(
        input?.destination_address ||
        input?.dropoff_address ||
        ""
      ).trim();

    const customer_phone =
      String(
        input?.customer_phone ||
        input?.caller_phone ||
        ""
      ).trim();

    const scheduled_at =
      String(
        input?.scheduled_at ||
        ""
      ).trim();

    const timezone =
      String(
        input?.timezone ||
        SCHEDULED_BOOKING_TIME_ZONE
      ).trim();

    const notes =
      input?.notes != null
        ? String(input.notes)
        : "";

    const vapiCallId =
      String(
        body?.message?.call?.id ||
        input?.vapi_call_id ||
        ""
      ).trim();

    if (
      !pickup_address ||
      !destination_address
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "Missing pickup_address or destination_address"
        },
        200
      );
    }

    if (
      !isLikelyE164(
        customer_phone
      )
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "customer_phone must be E.164"
        },
        200
      );
    }

    let schedule;

    try {
      schedule =
        parseScheduledBookingTime({
          scheduledAt:
            scheduled_at,

          timeZone:
            timezone
        });
    } catch (error) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            String(
              error?.message ||
              error
            )
        },
        200
      );
    }

    console.log(
      "[/create-scheduled-booking] input",
      {
        hasPickupAddress:
          Boolean(
            pickup_address
          ),

        hasDestinationAddress:
          Boolean(
            destination_address
          ),

        customer_phone:
          maskPhone(
            customer_phone
          ),

        scheduledAt:
          schedule
            .scheduledAtIso,

        timezone,

        notesLen:
          notes.length,

        hasToolCallId:
          Boolean(
            toolCallId
          )
      }
    );

    /*
     * Prevent a duplicate future booking
     * around the same scheduled time.
     */
    try {
      const supabase =
        getSupabaseAdmin();

      const duplicateWindowMs =
        5 * 60 * 1000;

      const duplicateStart =
        new Date(
          Date.parse(
            schedule
              .scheduledAtIso
          ) -
          duplicateWindowMs
        ).toISOString();

      const duplicateEnd =
        new Date(
          Date.parse(
            schedule
              .scheduledAtIso
          ) +
          duplicateWindowMs
        ).toISOString();

      const {
        data: duplicate,
        error:
          duplicateError
      } = await supabase
        .from("booking_index")
        .select(
          [
            "order_id",
            "scheduled_at",
            "status"
          ].join(",")
        )
        .eq(
          "customer_phone_e164",
          customer_phone
        )
        .eq(
          "booking_type",
          "scheduled"
        )
        .neq(
          "status",
          "cancelled"
        )
        .gte(
          "scheduled_at",
          duplicateStart
        )
        .lte(
          "scheduled_at",
          duplicateEnd
        )
        .limit(1)
        .maybeSingle();

      if (duplicateError) {
        throw duplicateError;
      }

      if (duplicate?.order_id) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            error:
              "DUPLICATE_SCHEDULED_BOOKING",
            message:
              "A scheduled booking already exists near this time."
          },
          200
        );
      }
    } catch (error) {
      console.error(
        "[SCHEDULED BOOKING] duplicate check failed",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "Scheduled booking lookup unavailable"
        },
        200
      );
    }

    let result;

    try {
      result =
        await createScheduledBookerOrderOfficial({
          pickup_address,
          destination_address,
          customer_phone,

          scheduledUnixSeconds:
            schedule
              .scheduledUnixSeconds,

          notes
        });
    } catch (error) {
      console.error(
        "[CREATE SCHEDULED BOOKING] failed",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      result = {
        success: false,
        error:
          "Scheduled booking service unavailable"
      };
    }

    if (!result.success) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        result,
        200
      );
    }

    /*
     * TaxiCaller already created the booking.
     * A Supabase failure must never trigger
     * another TaxiCaller booking attempt.
     */
    let bookingIndexSaved =
      false;

    try {
      const nowIso =
        new Date().toISOString();

      const supabase =
        getSupabaseAdmin();

      const {
        error
      } = await supabase
        .from("booking_index")
        .upsert(
          {
            customer_phone_e164:
              customer_phone,

            order_id:
              result.booking_id,

            vapi_call_id:
              vapiCallId ||
              null,

            tool_call_id:
              toolCallId ||
              null,

            pickup_lat:
              result.pickup.lat,

            pickup_lon:
              result.pickup.lng,

            booking_type:
              "scheduled",

            scheduled_at:
              schedule
                .scheduledAtIso,

            timezone,

            status:
              "scheduled",

            dispatch_status:
              result
                .dispatch_status,

            source:
              "vapi_sarah",

            last_synced_at:
              nowIso,

            updated_at:
              nowIso
          },
          {
            onConflict:
              "order_id",

            ignoreDuplicates:
              false
          }
        );

      if (error) {
        throw error;
      }

      bookingIndexSaved =
        true;

      console.log(
        "[BOOKING INDEX] scheduled booking saved",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          orderId:
            String(
              result.booking_id
            ),

          scheduledAt:
            schedule
              .scheduledAtIso,

          timezone
        }
      );
    } catch (error) {
      console.error(
        "[BOOKING INDEX] scheduled save failed",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          orderId:
            String(
              result.booking_id
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );
    }

    return sendVapiOrSimple(
      res,
      toolCallId,
      {
        success: true,

        booking_id:
          result.booking_id,

        booking_type:
          "scheduled",

        scheduled_at:
          schedule
            .scheduledAtIso,

        timezone,

        auto_dispatch_started:
          false,

        dispatch_status:
          result
            .dispatch_status,

        eta_minutes:
          null,

        booking_index_saved:
          bookingIndexSaved
      },
      200
    );
  }
);
/**
 * =========================
 * /create-recurring-scheduled-bookings
 * =========================
 * Creates five consecutive future bookings
 * beginning on the next requested weekday,
 * all at the same America/New_York local time.
 */
app.post(
  "/create-recurring-scheduled-bookings",
  async (req, res) => {
    let body;

    try {
      body =
        parseBodyOnce(req);
    } catch (error) {
      return res
        .status(400)
        .json({
          ok: false,
          error:
            "INVALID_JSON_BODY",
          message:
            String(
              error?.message ||
              error
            )
        });
    }

    const {
      toolCallId,
      args
    } = extractVapiToolCall(
      body
    );

    const input =
      toolCallId
        ? args
        : body;

    const pickup_address =
      String(
        input?.pickup_address ||
        ""
      ).trim();

    const destination_address =
      String(
        input?.destination_address ||
        input?.dropoff_address ||
        ""
      ).trim();

    const customer_phone =
      String(
        input?.customer_phone ||
        input?.caller_phone ||
        ""
      ).trim();

    const local_time =
      String(
        input?.local_time ||
        ""
      ).trim();

    const timezone =
      String(
        input?.timezone ||
        SCHEDULED_BOOKING_TIME_ZONE
      ).trim();

    const requestedPattern =
  String(
    input?.pattern ||
    "next_five_consecutive_days"
  )
    .trim()
    .toLowerCase();

const pattern =
  requestedPattern ===
    "next_monday_through_friday"
      ? "next_five_consecutive_days"
      : requestedPattern;

const start_weekday =
  requestedPattern ===
    "next_monday_through_friday"
      ? "monday"
      : String(
          input?.start_weekday ||
          ""
        )
          .trim()
          .toLowerCase();

const consecutive_days =
  Number(
    input?.consecutive_days ??
    5
  );

    const notes =
      input?.notes != null
        ? String(input.notes)
        : "";

    const vapiCallId =
      String(
        body?.message?.call?.id ||
        input?.vapi_call_id ||
        ""
      ).trim();

    if (
      !pickup_address ||
      !destination_address
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "Missing pickup_address or destination_address"
        },
        200
      );
    }

    if (
      !isLikelyE164(
        customer_phone
      )
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "customer_phone must be E.164"
        },
        200
      );
    }

    if (
      timezone !==
      SCHEDULED_BOOKING_TIME_ZONE
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "timezone must be America/New_York"
        },
        200
      );
    }

    if (
  pattern !==
  "next_five_consecutive_days"
) {
  return sendVapiOrSimple(
    res,
    toolCallId,
    {
      success: false,
      error:
        "UNSUPPORTED_RECURRING_PATTERN"
    },
    200
  );
}

if (
  consecutive_days !== 5
) {
  return sendVapiOrSimple(
    res,
    toolCallId,
    {
      success: false,
      error:
        "consecutive_days must be exactly 5"
    },
    200
  );
}

if (
  !Object.prototype
    .hasOwnProperty.call(
      WEEKDAY_TO_INDEX,
      start_weekday
    )
) {
  return sendVapiOrSimple(
    res,
    toolCallId,
    {
      success: false,
      error:
        "Invalid start_weekday"
    },
    200
  );
}
    let normalizedTime;
    let schedules;

    try {
      normalizedTime =
        parseLocalTimeHHMM(
          local_time
        ).normalized;

      const easternClock =
        getEasternClockContext();

      const firstLocalDate =
  getNextWeekdayDate(
    easternClock.date,
    start_weekday
  );

schedules =
  Array.from(
    {
      length:
        consecutive_days
    },
    (_, index) => {
      const localDate =
        addDaysToIsoDate(
          firstLocalDate,
          index
        );

            return {
              sequence:
                index + 1,

              ...zonedLocalDateTimeToUtc({
                localDate,

                localTime:
                  normalizedTime,

                timeZone:
                  timezone
              })
            };
          }
        );

      for (
        const schedule
        of schedules
      ) {
        const delayMs =
          schedule.utcMs -
          Date.now();

        if (
          delayMs <
          MIN_SCHEDULE_NOTICE_MS
        ) {
          throw new Error(
            "Every booking must be at least 15 minutes in the future"
          );
        }

        if (
          delayMs >
          MAX_SCHEDULE_ADVANCE_MS
        ) {
          throw new Error(
            "A booking cannot be more than 365 days in advance"
          );
        }
      }
    } catch (error) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            String(
              error?.message ||
              error
            )
        },
        200
      );
    }

    console.log(
      "[RECURRING BOOKING] input",
      {
        customer_phone:
          maskPhone(
            customer_phone
          ),

        startLocalDate:
          schedules[0]
            .localDate,

        endLocalDate:
          schedules[4]
            .localDate,

        localTime:
          normalizedTime,

        timezone,

        requestedCount:
          schedules.length,

        hasPickupAddress:
          Boolean(
            pickup_address
          ),

        hasDestinationAddress:
          Boolean(
            destination_address
          )
      }
    );

    /*
     * Preflight every date before creating
     * the first TaxiCaller order.
     */
    try {
      const supabase =
        getSupabaseAdmin();

      const duplicateWindowMs =
        5 * 60 * 1000;

      const rangeStart =
        new Date(
          schedules[0].utcMs -
          duplicateWindowMs
        ).toISOString();

      const rangeEnd =
        new Date(
          schedules[
            schedules.length - 1
          ].utcMs +
          duplicateWindowMs
        ).toISOString();

      const {
        data: existingRows,
        error:
          existingError
      } = await supabase
        .from("booking_index")
        .select(
          [
            "order_id",
            "scheduled_at",
            "status"
          ].join(",")
        )
        .eq(
          "customer_phone_e164",
          customer_phone
        )
        .eq(
          "booking_type",
          "scheduled"
        )
        .neq(
          "status",
          "cancelled"
        )
        .gte(
          "scheduled_at",
          rangeStart
        )
        .lte(
          "scheduled_at",
          rangeEnd
        );

      if (existingError) {
        throw existingError;
      }

      const existing =
        Array.isArray(
          existingRows
        )
          ? existingRows
          : [];

      const conflictDates =
        schedules
          .filter(
            (schedule) =>
              existing.some(
                (row) => {
                  const existingMs =
                    Date.parse(
                      row.scheduled_at
                    );

                  return (
                    Number.isFinite(
                      existingMs
                    ) &&
                    Math.abs(
                      existingMs -
                      schedule.utcMs
                    ) <=
                      duplicateWindowMs
                  );
                }
              )
          )
          .map(
            (schedule) =>
              schedule.localDate
          );

      if (
        conflictDates.length > 0
      ) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,

            error:
              "DUPLICATE_RECURRING_BOOKING",

            message:
              "One or more bookings already exist near the requested times.",

            conflict_local_dates:
              conflictDates
          },
          200
        );
      }
    } catch (error) {
      console.error(
        "[RECURRING BOOKING] duplicate preflight failed",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "Recurring booking lookup unavailable"
        },
        200
      );
    }

    /*
     * Geocode and calculate the route once.
     * The same validated route is reused for
     * all five TaxiCaller orders.
     */
    let pickup;
    let destination;
    let route;
    let jwt;

    try {
      requireOfficialEnv();
      requireEnv(
        "GOOGLE_MAPS_API_KEY"
      );

      [
        pickup,
        destination
      ] = await Promise.all([
        geocode(
          pickup_address
        ),

        geocode(
          destination_address
        )
      ]);

      route =
        await directions(
          pickup,
          destination
        );

      jwt =
        await getOfficialTaxiCallerJwt();
    } catch (error) {
      console.error(
        "[RECURRING BOOKING] preparation failed",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "Recurring booking preparation failed"
        },
        200
      );
    }

    const seriesId =
      randomUUID();

    const seriesTotal =
      schedules.length;

    const createdBookings =
      [];

    let failure = null;

    const bookerUrl =
      joinUrl(
        TAXICALLER_OFFICIAL_API_BASE_URL,
        "/api/v1/booker/order"
      );

    for (
      const schedule
      of schedules
    ) {
      let bookingId = null;

      try {
        const payload =
          buildOfficialBookerOrderPayload({
            pickup,

            dropoff:
              destination,

            customerPhone:
              customer_phone,

            notes
          });

        payload.order.route
          .nodes[0]
          .times.arrive.target =
            schedule.unixSeconds;

        payload.order.route
          .nodes[0]
          .times.arrive.latest =
            0;

        payload.order.route
          .meta.dist =
            route.dist;

        payload.order.route
          .meta.est_dur =
            route.edur;

        payload.order.route
          .legs[0]
          .meta.dist =
            route.dist;

        payload.order.route
          .legs[0]
          .meta.est_dur =
            route.edur;

        payload.order.route
          .legs[0]
          .pts =
            route.pts;

        console.log(
          "[RECURRING BOOKER] request",
          {
            seriesId,

            sequence:
              schedule.sequence,

            total:
              seriesTotal,

            customer_phone:
              maskPhone(
                customer_phone
              ),

            scheduledAt:
              schedule.iso
          }
        );

        const response =
          await fetch(
            bookerUrl,
            {
              method: "POST",

              headers: {
                "content-type":
                  "application/json",

                accept:
                  "application/json",

                authorization:
                  `Bearer ${jwt}`
              },

              body:
                JSON.stringify(
                  payload
                )
            }
          );

        const text =
          await response.text();

        let data = {};

        try {
          data =
            JSON.parse(text);
        } catch {
          data = {};
        }

        console.log(
          "[RECURRING BOOKER] response",
          {
            seriesId,

            sequence:
              schedule.sequence,

            status:
              response.status,

            ok:
              response.ok
          }
        );

        if (!response.ok) {
          throw new Error(
            `TaxiCaller order error ${response.status}`
          );
        }

        bookingId =
          data?.order?.order_id ??
          null;

        if (!bookingId) {
          throw new Error(
            "TaxiCaller response did not include order_id"
          );
        }
      } catch (error) {
        failure = {
          stage:
            "taxicaller_create",

          sequence:
            schedule.sequence,

          local_date:
            schedule.localDate,

          message:
            String(
              error?.message ||
              error
            )
        };

        console.error(
          "[RECURRING BOOKER] creation failed",
          {
            seriesId,

            sequence:
              schedule.sequence,

            message:
              failure.message
          }
        );

        break;
      }

      /*
       * TaxiCaller already created this order.
       * Save it before creating the next one.
       */
      try {
        const nowIso =
          new Date().toISOString();

        const supabase =
          getSupabaseAdmin();

        const {
          error
        } = await supabase
          .from("booking_index")
          .upsert(
            {
              customer_phone_e164:
                customer_phone,

              order_id:
                String(
                  bookingId
                ),

              vapi_call_id:
                vapiCallId ||
                null,

              tool_call_id:
  schedule.sequence === 1
    ? toolCallId || null
    : null,

              pickup_lat:
                pickup.lat,

              pickup_lon:
                pickup.lon,

              booking_type:
                "scheduled",

              scheduled_at:
                schedule.iso,

              timezone,

              status:
                "scheduled",

              dispatch_status:
                "scheduled_pending_dispatch",

              series_id:
                seriesId,

              series_sequence:
                schedule.sequence,

              series_total:
                seriesTotal,

              source:
                "vapi_sarah",

              last_synced_at:
                nowIso,

              updated_at:
                nowIso
            },
            {
              onConflict:
                "order_id",

              ignoreDuplicates:
                false
            }
          );

        if (error) {
          throw error;
        }

        createdBookings.push({
          booking_id:
            String(
              bookingId
            ),

          sequence:
            schedule.sequence,

          local_date:
            schedule.localDate,

          local_time:
            schedule.localTime,

          scheduled_at:
            schedule.iso,

          booking_index_saved:
            true
        });
      } catch (error) {
        createdBookings.push({
          booking_id:
            String(
              bookingId
            ),

          sequence:
            schedule.sequence,

          local_date:
            schedule.localDate,

          local_time:
            schedule.localTime,

          scheduled_at:
            schedule.iso,

          booking_index_saved:
            false
        });

        failure = {
          stage:
            "booking_index_save",

          sequence:
            schedule.sequence,

          local_date:
            schedule.localDate,

          message:
            String(
              error?.message ||
              error
            )
        };

        console.error(
          "[RECURRING BOOKING] index save failed",
          {
            seriesId,

            sequence:
              schedule.sequence,

            orderId:
              String(
                bookingId
              ),

            message:
              failure.message
          }
        );

        /*
         * Stop here. Do not create more orders
         * without a persistent record.
         */
        break;
      }
    }

    const complete =
      createdBookings.length ===
        seriesTotal &&
      failure === null;

    const partialSuccess =
      createdBookings.length > 0 &&
      !complete;

    console.log(
      "[RECURRING BOOKING] completed",
      {
        seriesId,

        requestedCount:
          seriesTotal,

        createdCount:
          createdBookings.length,

        complete,

        partialSuccess
      }
    );

    return sendVapiOrSimple(
      res,
      toolCallId,
      {
        success:
          complete,

        partial_success:
          partialSuccess,

        series_id:
          seriesId,

        pattern,

start_weekday,

consecutive_days,

        requested_count:
          seriesTotal,

        created_count:
          createdBookings.length,

        start_local_date:
          schedules[0]
            .localDate,

        end_local_date:
          schedules[
            schedules.length - 1
          ].localDate,

        local_time:
          normalizedTime,

        timezone,

        auto_dispatch_started:
          false,

        dispatch_status:
          complete
            ? "scheduled_pending_dispatch"
            : "partial_series_requires_review",

        bookings:
          createdBookings,

        error:
          failure
            ? {
                stage:
                  failure.stage,

                sequence:
                  failure.sequence,

                local_date:
                  failure.local_date,

                message:
                  failure.message
              }
            : null
      },
      200
    );
  }
);
/**
 * =========================
 * /list-upcoming-bookings
 * =========================
 * Read-only lookup of active future
 * scheduled bookings for one caller.
 */
app.post(
  "/list-upcoming-bookings",
  async (req, res) => {
    let body;

    try {
      body =
        parseBodyOnce(req);
    } catch (error) {
      return res
        .status(400)
        .json({
          ok: false,

          error:
            "INVALID_JSON_BODY",

          message:
            String(
              error?.message ||
              error
            )
        });
    }

    const {
      toolCallId,
      args
    } = extractVapiToolCall(
      body
    );

    const input =
      toolCallId
        ? args
        : body;

    const customer_phone =
      String(
        input?.customer_phone ||
        input?.caller_phone ||
        ""
      ).trim();

    const requestedLimit =
      Number(
        input?.max_results ||
        20
      );

    const maxResults =
      Number.isFinite(
        requestedLimit
      )
        ? Math.max(
            1,
            Math.min(
              50,
              Math.floor(
                requestedLimit
              )
            )
          )
        : 20;

    if (
      !isLikelyE164(
        customer_phone
      )
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          found: false,

          error:
            "customer_phone must be E.164"
        },
        200
      );
    }

    if (
      !BOOKING_INDEX_READ_ENABLED
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          found: false,

          error:
            "BOOKING_INDEX_READ_DISABLED"
        },
        200
      );
    }

    try {
      const nowIso =
        new Date().toISOString();

      const supabase =
        getSupabaseAdmin();

      const {
        data,
        error
      } = await supabase
        .from(
          "booking_index"
        )
        .select(
          [
            "order_id",
            "scheduled_at",
            "timezone",
            "status",
            "dispatch_status",
            "series_id",
            "series_sequence",
            "series_total",
            "created_at"
          ].join(",")
        )
        .eq(
          "customer_phone_e164",
          customer_phone
        )
        .eq(
          "booking_type",
          "scheduled"
        )
        .neq(
          "status",
          "cancelled"
        )
        .gte(
          "scheduled_at",
          nowIso
        )
        .order(
          "scheduled_at",
          {
            ascending: true
          }
        )
        .limit(
          maxResults
        );

      if (error) {
        throw error;
      }

            const rows =
        Array.isArray(data)
          ? data
          : [];

      /*
       * Verify every Supabase candidate directly
       * against TaxiCaller before reporting it.
       */
      let liveChecks;

      try {
        const jwt =
          await getOfficialTaxiCallerJwt();

        liveChecks =
          await Promise.all(
            rows.map(
              async (row) => ({
                row,

                live:
                  await getLiveTaxiCallerOrderState({
                    orderId:
                      row.order_id,

                    jwt
                  })
              })
            )
          );
      } catch (error) {
        console.error(
          "[UPCOMING BOOKINGS] live verification failed",
          {
            phone:
              maskPhone(
                customer_phone
              ),

            message:
              String(
                error?.message ||
                error
              )
          }
        );

        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,

            found: false,

            live_verified:
              false,

            error:
              "LIVE_TAXICALLER_VERIFICATION_FAILED"
          },
          200
        );
      }

      const activeChecks =
        liveChecks.filter(
          (check) =>
            check.live.active ===
            true
        );

      const inactiveChecks =
        liveChecks.filter(
          (check) =>
            check.live.active ===
            false
        );

      /*
       * Synchronize deleted or inaccessible
       * TaxiCaller orders back to Supabase.
       */
      if (
        BOOKING_INDEX_WRITE_ENABLED &&
        inactiveChecks.length > 0
      ) {
        try {
          const nowIso =
            new Date().toISOString();

          const inactiveOrderIds =
            inactiveChecks.map(
              (check) =>
                String(
                  check.row.order_id
                )
            );

          const {
            error:
              synchronizationError
          } = await supabase
            .from(
              "booking_index"
            )
            .update({
              status:
                "cancelled",

              dispatch_status:
                "taxicaller_not_accessible",

              cancelled_at:
                nowIso,

              last_synced_at:
                nowIso,

              updated_at:
                nowIso
            })
            .in(
              "order_id",
              inactiveOrderIds
            );

          if (
            synchronizationError
          ) {
            throw synchronizationError;
          }

          console.log(
            "[UPCOMING BOOKINGS] inactive orders synchronized",
            {
              phone:
                maskPhone(
                  customer_phone
                ),

              count:
                inactiveOrderIds.length
            }
          );
        } catch (error) {
          /*
           * TaxiCaller verification succeeded.
           * A Supabase synchronization failure
           * must not make Sarah report stale data.
           */
          console.error(
            "[UPCOMING BOOKINGS] inactive synchronization failed",
            {
              phone:
                maskPhone(
                  customer_phone
                ),

              message:
                String(
                  error?.message ||
                  error
                )
            }
          );
        }
      }

      const activeRows =
        activeChecks.map(
          (check) =>
            check.row
        );

      const bookings =
        activeRows.map(
          (row) => {
            const local =
              formatScheduledDateTime({
                scheduledAt:
                  row.scheduled_at,

                timeZone:
                  row.timezone ||
                  SCHEDULED_BOOKING_TIME_ZONE
              });

            return {
              booking_id:
                String(
                  row.order_id
                ),

              scheduled_at:
                row.scheduled_at,

              local_date:
                local.local_date,

              local_time:
                local.local_time,

              local_weekday:
                local.local_weekday,

              timezone:
                local.timezone,

              status:
                row.status,

              dispatch_status:
                row.dispatch_status ||
                null,

              series_id:
                row.series_id ||
                null,

              series_sequence:
                row.series_sequence ||
                null,

              series_total:
                row.series_total ||
                null
            };
          }
        );

      const seriesById =
        new Map();

      const individualBookings =
        [];

      for (
        const booking
        of bookings
      ) {
        if (
          !booking.series_id
        ) {
          individualBookings.push(
            booking
          );

          continue;
        }

        if (
          !seriesById.has(
            booking.series_id
          )
        ) {
          seriesById.set(
            booking.series_id,
            {
              series_id:
                booking.series_id,

              expected_count:
                booking.series_total ||
                5,

              active_count:
                0,

              start_local_date:
                booking.local_date,

              end_local_date:
                booking.local_date,

              local_time:
                booking.local_time,

              timezone:
                booking.timezone,

              bookings:
                []
            }
          );
        }

        const series =
          seriesById.get(
            booking.series_id
          );

        series.bookings.push(
          booking
        );

        series.active_count += 1;

        series.end_local_date =
          booking.local_date;
      }

      const series =
        Array.from(
          seriesById.values()
        );

      console.log(
        "[UPCOMING BOOKINGS] lookup",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          totalCount:
            bookings.length,

          seriesCount:
            series.length,

          individualCount:
            individualBookings.length
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
                    success: true,

          live_verified:
            true,

          found:
            bookings.length > 0,

          customer_phone:
            customer_phone,

          checked_count:
            liveChecks.length,

          active_count:
            activeChecks.length,

          cancelled_or_missing_count:
            inactiveChecks.length,

          total_count:
            bookings.length,

          series_count:
            series.length,

          individual_count:
            individualBookings.length,

          series,

          individual_bookings:
            individualBookings
        },
        200
      );
    } catch (error) {
      console.error(
        "[UPCOMING BOOKINGS] lookup failed",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          found: false,

          error:
            "Upcoming booking lookup unavailable"
        },
        200
      );
    }
  }
);
/**
 * =========================
 * /cancel-upcoming-bookings
 * =========================
 * Cancels one future booking or every
 * active future booking in one series.
 *
 * Protected by x-probe-secret.
 */
app.post(
  "/cancel-upcoming-bookings",
  requireProbeSecret,
  async (req, res) => {
    let body;

    try {
      body =
        parseBodyOnce(req);
    } catch (error) {
      return res
        .status(400)
        .json({
          ok: false,

          error:
            "INVALID_JSON_BODY",

          message:
            String(
              error?.message ||
              error
            )
        });
    }

    const {
      toolCallId,
      args
    } = extractVapiToolCall(
      body
    );

    const input =
      toolCallId
        ? args
        : body;

    const customer_phone =
      String(
        input?.customer_phone ||
        input?.caller_phone ||
        ""
      ).trim();

    const scope =
      String(
        input?.scope ||
        ""
      )
        .trim()
        .toLowerCase();

    const booking_id =
      String(
        input?.booking_id ||
        input?.order_id ||
        ""
      ).trim();

    const series_id =
      String(
        input?.series_id ||
        ""
      ).trim();

    const confirmed =
      input?.confirmed ===
      true;

    const reason =
      String(
        input?.reason ||
        "Requested by customer"
      )
        .trim()
        .slice(
          0,
          500
        );

    if (
      !isLikelyE164(
        customer_phone
      )
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          error:
            "customer_phone must be E.164"
        },
        200
      );
    }

    if (!confirmed) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          confirmation_required:
            true,

          error:
            "EXPLICIT_CONFIRMATION_REQUIRED"
        },
        200
      );
    }

    if (
      scope !==
        "single_booking" &&
      scope !==
        "entire_series"
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          error:
            "scope must be single_booking or entire_series"
        },
        200
      );
    }

    if (
      scope ===
        "single_booking" &&
      !booking_id
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          error:
            "booking_id is required for single_booking"
        },
        200
      );
    }

    if (
      scope ===
        "entire_series" &&
      !series_id
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          error:
            "series_id is required for entire_series"
        },
        200
      );
    }

    if (
      !BOOKING_INDEX_READ_ENABLED
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          error:
            "BOOKING_INDEX_READ_DISABLED"
        },
        200
      );
    }

    try {
      const nowIso =
        new Date().toISOString();

      const supabase =
        getSupabaseAdmin();

      /*
       * Every cancellation target must belong
       * to the caller's phone number.
       */
      let query =
        supabase
          .from(
            "booking_index"
          )
          .select(
            [
              "order_id",
              "scheduled_at",
              "timezone",
              "status",
              "dispatch_status",
              "series_id",
              "series_sequence",
              "series_total"
            ].join(",")
          )
          .eq(
            "customer_phone_e164",
            customer_phone
          )
          .eq(
            "booking_type",
            "scheduled"
          )
          .neq(
            "status",
            "cancelled"
          )
          .gte(
            "scheduled_at",
            nowIso
          )
          .order(
            "scheduled_at",
            {
              ascending: true
            }
          );

      if (
        scope ===
        "single_booking"
      ) {
        query =
          query
            .eq(
              "order_id",
              booking_id
            )
            .limit(1);
      } else {
        query =
          query.eq(
            "series_id",
            series_id
          );
      }

      const {
        data,
        error
      } = await query;

      if (error) {
        throw error;
      }

      const matchingRows =
        Array.isArray(data)
          ? data
          : [];

      if (
        matchingRows.length === 0
      ) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: true,

            found: false,

            scope,

            cancelled_count:
              0,

            already_inactive_count:
              0,

            failed_count:
              0,

            message:
              "NO_ACTIVE_MATCHING_BOOKINGS"
          },
          200
        );
      }

      const jwt =
        await getOfficialTaxiCallerJwt();

      const cancelledBookings =
        [];

      const alreadyInactiveBookings =
        [];

      const failedBookings =
        [];

      const synchronizeInactiveRow =
        async ({
          orderId,
          dispatchStatus
        }) => {
          if (
            !BOOKING_INDEX_WRITE_ENABLED
          ) {
            return false;
          }

          const synchronizedAt =
            new Date().toISOString();

          const {
            error:
              updateError
          } = await supabase
            .from(
              "booking_index"
            )
            .update({
              status:
                "cancelled",

              dispatch_status:
                dispatchStatus,

              cancelled_at:
                synchronizedAt,

              last_synced_at:
                synchronizedAt,

              updated_at:
                synchronizedAt
            })
            .eq(
              "customer_phone_e164",
              customer_phone
            )
            .eq(
              "order_id",
              String(orderId)
            );

          if (updateError) {
            throw updateError;
          }

          return true;
        };

      /*
       * Process sequentially to avoid sending a
       * cancellation burst to TaxiCaller.
       */
      for (
        const row
        of matchingRows
      ) {
        const orderId =
          String(
            row.order_id
          );

        let local;

        try {
          local =
            formatScheduledDateTime({
              scheduledAt:
                row.scheduled_at,

              timeZone:
                row.timezone ||
                SCHEDULED_BOOKING_TIME_ZONE
            });

          const live =
            await getLiveTaxiCallerOrderState({
              orderId,
              jwt
            });

          if (!live.active) {
            let bookingIndexUpdated =
              false;

            try {
              bookingIndexUpdated =
                await synchronizeInactiveRow({
                  orderId,

                  dispatchStatus:
                    "taxicaller_not_accessible"
                });
            } catch (error) {
              console.error(
                "[UPCOMING CANCEL] inactive synchronization failed",
                {
                  orderId,

                  message:
                    String(
                      error?.message ||
                      error
                    )
                }
              );
            }

            alreadyInactiveBookings.push({
              booking_id:
                orderId,

              local_date:
                local.local_date,

              local_time:
                local.local_time,

              local_weekday:
                local.local_weekday,

              booking_index_updated:
                bookingIndexUpdated
            });

            continue;
          }

          const cancellation =
            await cancelTaxiCallerOrderOfficial({
              orderId,
              jwt,
              reason
            });

          let bookingIndexUpdated =
            false;

          try {
            bookingIndexUpdated =
              await synchronizeInactiveRow({
                orderId,

                dispatchStatus:
                  cancellation
                    .already_inactive
                      ? "taxicaller_not_accessible"
                      : "cancelled_by_customer"
              });
          } catch (error) {
            console.error(
              "[UPCOMING CANCEL] Supabase update failed",
              {
                orderId,

                message:
                  String(
                    error?.message ||
                    error
                  )
              }
            );
          }

          if (
            cancellation
              .already_inactive
          ) {
            alreadyInactiveBookings.push({
              booking_id:
                orderId,

              local_date:
                local.local_date,

              local_time:
                local.local_time,

              local_weekday:
                local.local_weekday,

              booking_index_updated:
                bookingIndexUpdated
            });
          } else {
            cancelledBookings.push({
              booking_id:
                orderId,

              local_date:
                local.local_date,

              local_time:
                local.local_time,

              local_weekday:
                local.local_weekday,

              provider_confirmed:
                true,

              booking_index_updated:
                bookingIndexUpdated
            });
          }
        } catch (error) {
          failedBookings.push({
            booking_id:
              orderId,

            local_date:
              local?.local_date ||
              null,

            local_time:
              local?.local_time ||
              null,

            error:
              String(
                error?.message ||
                error
              )
          });

          console.error(
            "[UPCOMING CANCEL] booking failed",
            {
              orderId,

              message:
                String(
                  error?.message ||
                  error
                )
            }
          );
        }
      }

      const cancelledCount =
        cancelledBookings.length;

      const alreadyInactiveCount =
        alreadyInactiveBookings.length;

      const failedCount =
        failedBookings.length;

      const success =
        failedCount === 0;

      const partialSuccess =
        failedCount > 0 &&
        (
          cancelledCount > 0 ||
          alreadyInactiveCount > 0
        );

      console.log(
        "[UPCOMING CANCEL] completed",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          scope,

          requestedCount:
            matchingRows.length,

          cancelledCount,

          alreadyInactiveCount,

          failedCount
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success,

          partial_success:
            partialSuccess,

          found: true,

          scope,

          requested_count:
            matchingRows.length,

          cancelled_count:
            cancelledCount,

          already_inactive_count:
            alreadyInactiveCount,

          failed_count:
            failedCount,

          cancelled_bookings:
            cancelledBookings,

          already_inactive_bookings:
            alreadyInactiveBookings,

          failed_bookings:
            failedBookings
        },
        200
      );
    } catch (error) {
      console.error(
        "[UPCOMING CANCEL] failed",
        {
          phone:
            maskPhone(
              customer_phone
            ),

          scope,

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          error:
            "UPCOMING_CANCELLATION_UNAVAILABLE"
        },
        200
      );
    }
  }
);
/**
 * =========================
 * /cancel-booking
 * =========================
 * Accepts:
 * - Direct JSON: { caller_phone?, order_id?, reason? }
 * - Vapi tool-calls payload
 *
 * Behavior:
 * - Resolve from memory or booking_index.
 * - Cancel the order in TaxiCaller.
 * - Mark the booking as cancelled in Supabase.
 * - Clear matching in-memory records.
 */
app.post(
  "/cancel-booking",
  async (req, res) => {
    let body;

    try {
      body = parseBodyOnce(req);
    } catch (error) {
      return res.status(400).json({
        ok: false,
        error:
          "INVALID_JSON_BODY",
        message:
          String(
            error?.message ||
            error
          )
      });
    }

    const {
      toolCallId,
      args
    } = extractVapiToolCall(body);

    const input =
      toolCallId
        ? args
        : body;

    const phone =
      String(
        input?.caller_phone ||
        input?.customer_phone ||
        ""
      ).trim();

    let resolvedOrderId =
      String(
        input?.order_id || ""
      ).trim();

    const reason =
      input?.reason != null
        ? String(input.reason)
        : "";

    if (
      phone &&
      !isLikelyE164(phone)
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "Invalid phone. Must be E.164"
        },
        200
      );
    }

    /*
     * Resolve by phone:
     * 1. lastOrderByPhone
     * 2. booking_index
     */
    if (
      !resolvedOrderId &&
      phone
    ) {
      let rec = null;

      try {
        rec =
          await resolveRecentBookingByPhone(
            phone
          );
      } catch (error) {
        console.error(
          "[BOOKING INDEX] cancellation lookup failed",
          {
            phone:
              maskPhone(phone),

            message:
              String(
                error?.message ||
                error
              )
          }
        );

        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            error:
              "Booking lookup unavailable"
          },
          200
        );
      }

      if (rec?.orderId) {
        resolvedOrderId =
          String(rec.orderId);
      }
    }

    if (!resolvedOrderId) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "MISSING_ORDER_ID",
          message:
            "No recent booking was found to cancel."
        },
        200
      );
    }

    try {
      requireOfficialEnv();

      const jwt =
        await getOfficialTaxiCallerJwt();

      const url = joinUrl(
        TAXICALLER_OFFICIAL_API_BASE_URL,
        `/api/v1/booker/order/${encodeURIComponent(
          resolvedOrderId
        )}/cancel`
      );

      const tcRes =
        await fetch(
          url,
          {
            method: "POST",

            headers: {
              "content-type":
                "application/json",

              accept:
                "application/json",

              authorization:
                `Bearer ${jwt}`
            },

            body:
              JSON.stringify({
                reason
              })
          }
        );

      const text =
        await tcRes.text();

      let data;

      try {
        data =
          JSON.parse(text);
      } catch {
        data = {
          raw: text
        };
      }

      if (!tcRes.ok) {
        console.error(
          "[CANCEL BOOKING] TaxiCaller rejected cancellation",
          {
            orderId:
              String(
                resolvedOrderId
              ),

            status:
              tcRes.status
          }
        );

        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            order_id:
              resolvedOrderId,
            error:
              `Cancel error ${tcRes.status}`
          },
          200
        );
      }

      /*
       * TaxiCaller already canceled the order.
       * A Supabase failure must not turn this
       * into a failed cancellation.
       */
      let bookingIndexUpdated =
        false;

      if (
        BOOKING_INDEX_WRITE_ENABLED
      ) {
        try {
          const nowIso =
            new Date().toISOString();

          const supabase =
            getSupabaseAdmin();

          const {
            data: updatedRows,
            error: updateError
          } = await supabase
            .from("booking_index")
            .update({
              status:
                "cancelled",

              cancelled_at:
                nowIso,

              last_synced_at:
                nowIso,

              updated_at:
                nowIso
            })
            .eq(
              "order_id",
              String(
                resolvedOrderId
              )
            )
            .select(
              "order_id"
            );

          if (updateError) {
            throw updateError;
          }

          bookingIndexUpdated =
            Array.isArray(
              updatedRows
            ) &&
            updatedRows.length > 0;

          console.log(
            "[BOOKING INDEX] cancellation saved",
            {
              orderId:
                String(
                  resolvedOrderId
                ),

              updated:
                bookingIndexUpdated
            }
          );
        } catch (error) {
          console.error(
            "[BOOKING INDEX] cancellation update failed",
            {
              orderId:
                String(
                  resolvedOrderId
                ),

              message:
                String(
                  error?.message ||
                  error
                )
            }
          );
        }
      }

      /*
       * Remove every cached phone record
       * pointing to the cancelled order.
       */
      for (
        const [
          phoneKey,
          record
        ] of lastOrderByPhone
      ) {
        if (
          String(
            record?.orderId || ""
          ) ===
          String(
            resolvedOrderId
          )
        ) {
          lastOrderByPhone.delete(
            phoneKey
          );
        }
      }

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: true,

          order_id:
            resolvedOrderId,

          status:
            "cancelled",

          booking_index_updated:
            bookingIndexUpdated
        },
        200
      );
    } catch (error) {
      console.error(
        "[CANCEL BOOKING] failed",
        {
          orderId:
            String(
              resolvedOrderId
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          order_id:
            resolvedOrderId,

          error:
            String(
              error?.message ||
              error
            )
        },
        200
      );
    }
  }
);
/**
 * =========================
 * /get-booking-eta
 * =========================
 * Accepts:
 * - Direct JSON: { order_id?, caller_phone? }
 * - Vapi tool-calls payload
 *
 * Behavior:
 * - Resolve the booking from memory or booking_index.
 * - Check TaxiCaller status before calculating ETA.
 * - If the driver is waiting at pickup, return arrived.
 * - Otherwise, use vehicle position and Google Routes.
 */
app.post(
  "/get-booking-eta",
  async (req, res) => {
    let body;

    try {
      body = parseBodyOnce(req);
    } catch (error) {
      return res.status(400).json({
        ok: false,
        error:
          "INVALID_JSON_BODY",
        message:
          String(
            error?.message ||
            error
          )
      });
    }

    const {
      toolCallId,
      args
    } = extractVapiToolCall(body);

    const input =
      toolCallId
        ? args
        : body;

    const caller_phone =
      String(
        input?.caller_phone ||
        input?.customer_phone ||
        ""
      ).trim();

    let order_id =
      String(
        input?.order_id || ""
      ).trim();

    let rec = null;

    /*
     * Resolve the recent booking using:
     * 1. lastOrderByPhone
     * 2. booking_index when enabled
     */
    if (caller_phone) {
      try {
        rec =
          await resolveRecentBookingByPhone(
            caller_phone
          );
      } catch (error) {
        console.error(
          "[BOOKING INDEX] ETA lookup failed",
          {
            phone:
              maskPhone(
                caller_phone
              ),

            message:
              String(
                error?.message ||
                error
              )
          }
        );

        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            error:
              "Booking lookup unavailable"
          },
          200
        );
      }
    }

    if (!order_id && rec?.orderId) {
      order_id =
        String(rec.orderId);
    }

    /*
     * If an explicit order_id does not match
     * the phone's latest booking, do not use
     * coordinates belonging to another order.
     */
    if (
      order_id &&
      rec?.orderId &&
      String(rec.orderId) !==
        String(order_id)
    ) {
      rec = null;
    }

    if (!order_id) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "No recent booking found for this phone number"
        },
        200
      );
    }

    try {
      requireOfficialEnv();

      const jwt =
        await getOfficialTaxiCallerJwt();

      /*
       * First check the official order status.
       */
      const statusUrl = joinUrl(
        TAXICALLER_OFFICIAL_API_BASE_URL,
        `/api/v1/booker/order/${encodeURIComponent(
          order_id
        )}/status`
      );

      const statusResponse =
        await fetch(
          statusUrl,
          {
            method: "GET",

            headers: {
              accept:
                "application/json",

              authorization:
                `Bearer ${jwt}`
            }
          }
        );

      const statusText =
        await statusResponse.text();

      let statusData;

      try {
        statusData =
          JSON.parse(statusText);
      } catch {
        statusData = {
          raw: statusText
        };
      }

      if (!statusResponse.ok) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            order_id,
            error:
              `Status error ${statusResponse.status}`,
            data:
              statusData
          },
          200
        );
      }

      const orderStatus =
        statusData?.order_status ||
        statusData;

      const jobState =
        String(
          orderStatus?.job?.state ||
          ""
        ).toLowerCase();

      const nodeReports =
        Array.isArray(
          orderStatus?.node_reports
        )
          ? orderStatus.node_reports
          : [];

      const pickupReport =
        nodeReports.find(
          (node) =>
            node?.seq === 0
        ) || null;

      const pickupArrivedAt =
        Number(
          pickupReport?.times
            ?.arrive || 0
        );

      const pickupDepartedAt =
        Number(
          pickupReport?.times
            ?.depart || 0
        );

      const driverAtPickup =
        jobState === "waiting" &&
        pickupArrivedAt > 0 &&
        pickupDepartedAt === 0;

      const passengerPickedUp =
        pickupDepartedAt > 0;

      const hasDriver =
        Boolean(
          orderStatus?.resource
            ?.driver?.id
        );

      const hasVehicle =
        Boolean(
          orderStatus?.resource
            ?.vehicle?.id
        );

      /*
       * The driver has arrived and is waiting.
       * No Google ETA calculation is needed.
       */
      if (driverAtPickup) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: true,
            order_id,
            status:
              "arrived",
            eta_minutes: 0,
            driver_at_pickup:
              true,
            passenger_picked_up:
              false,
            job_state:
              jobState,
            has_driver:
              hasDriver,
            has_vehicle:
              hasVehicle
          },
          200
        );
      }

      /*
       * The vehicle already departed from pickup.
       * ETA to pickup is no longer applicable.
       */
      if (passengerPickedUp) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: true,
            order_id,
            status:
              "picked_up",
            eta_minutes:
              null,
            driver_at_pickup:
              false,
            passenger_picked_up:
              true,
            job_state:
              jobState,
            has_driver:
              hasDriver,
            has_vehicle:
              hasVehicle
          },
          200
        );
      }

      const pickup =
        rec?.pickup;

      if (!pickup) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            order_id,
            error:
              "Missing pickup coordinates for ETA calculation"
          },
          200
        );
      }

      /*
       * The driver has not arrived.
       * Request current vehicle tracking.
       */
      const trackUrl = joinUrl(
        TAXICALLER_OFFICIAL_API_BASE_URL,
        `/api/v1/booker/order/${encodeURIComponent(
          order_id
        )}/track`
      );

      const trackResponse =
        await fetch(
          trackUrl,
          {
            method: "GET",

            headers: {
              accept:
                "application/json",

              authorization:
                `Bearer ${jwt}`
            }
          }
        );

      const trackText =
        await trackResponse.text();

      let trackData;

      try {
        trackData =
          JSON.parse(trackText);
      } catch {
        trackData = {
          raw: trackText
        };
      }

      if (!trackResponse.ok) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            order_id,
            error:
              `Track error ${trackResponse.status}`,
            data:
              trackData
          },
          200
        );
      }

      const pos =
        trackData?.track
          ?.vehicle?.pos;

      if (
        !Array.isArray(pos) ||
        pos.length < 2
      ) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: true,
            order_id,

            status:
              hasDriver
                ? "assigned_no_eta"
                : "not_assigned",

            eta_minutes:
              null,

            driver_at_pickup:
              false,

            passenger_picked_up:
              false,

            job_state:
              jobState,

            has_driver:
              hasDriver,

            has_vehicle:
              hasVehicle
          },
          200
        );
      }

      const vehicleLatLng =
        tcPosToLatLng(pos);

      const eta_minutes =
        await computeEtaMinutesGoogleRoutes(
          vehicleLatLng,
          pickup
        );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: true,
          order_id,
          status:
            "en_route",
          eta_minutes,
          driver_at_pickup:
            false,
          passenger_picked_up:
            false,
          job_state:
            jobState,
          has_driver:
            hasDriver,
          has_vehicle:
            hasVehicle
        },
        200
      );
    } catch (error) {
      console.error(
        "[GET BOOKING ETA] failed",
        {
          orderId:
            String(order_id),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          order_id,
          error:
            String(
              error?.message ||
              error
            )
        },
        200
      );
    }
  }
);
/**
 * =========================
 * /track-booking
 * =========================
 * Accepts:
 * - Direct JSON: { order_id?, caller_phone? }
 * - Vapi tool-calls payload
 *
 * Behavior:
 * - If order_id is provided, track that order.
 * - Otherwise, resolve the recent booking from
 *   memory or booking_index.
 */
app.post(
  "/track-booking",
  async (req, res) => {
    let body;

    try {
      body = parseBodyOnce(req);
    } catch (error) {
      return res.status(400).json({
        ok: false,
        error:
          "INVALID_JSON_BODY",
        message:
          String(
            error?.message ||
            error
          )
      });
    }

    const {
      toolCallId,
      args
    } = extractVapiToolCall(body);

    const input =
      toolCallId
        ? args
        : body;

    const caller_phone =
      String(
        input?.caller_phone ||
        input?.customer_phone ||
        ""
      ).trim();

    let order_id =
      String(
        input?.order_id || ""
      ).trim();

    /*
     * Resolve by phone using memory first,
     * then booking_index when enabled.
     */
    if (!order_id && caller_phone) {
      let rec = null;

      try {
        rec =
          await resolveRecentBookingByPhone(
            caller_phone
          );
      } catch (error) {
        console.error(
          "[BOOKING INDEX] tracking lookup failed",
          {
            phone:
              maskPhone(
                caller_phone
              ),

            message:
              String(
                error?.message ||
                error
              )
          }
        );

        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            error:
              "Booking lookup unavailable"
          },
          200
        );
      }

      if (!rec?.orderId) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            error:
              "No recent booking found for this phone number"
          },
          200
        );
      }

      order_id =
        String(rec.orderId);
    }

    if (!order_id) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "Missing order_id or caller_phone"
        },
        200
      );
    }

    try {
      requireOfficialEnv();

      const jwt =
        await getOfficialTaxiCallerJwt();

      const url = joinUrl(
        TAXICALLER_OFFICIAL_API_BASE_URL,
        `/api/v1/booker/order/${encodeURIComponent(
          order_id
        )}/track`
      );

      const tcRes =
        await fetch(
          url,
          {
            method: "GET",

            headers: {
              accept:
                "application/json",

              authorization:
                `Bearer ${jwt}`
            }
          }
        );

      const text =
        await tcRes.text();

      let data;

      try {
        data =
          JSON.parse(text);
      } catch {
        data = {
          raw: text
        };
      }

      if (!tcRes.ok) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,
            order_id,
            error:
              `Track error ${tcRes.status}`,
            data
          },
          200
        );
      }

      const track =
        data?.track ||
        data;

      const vehiclePosition =
        track?.vehicle?.pos;

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: true,
          order_id,

          tracking_available:
            Array.isArray(
              vehiclePosition
            ) &&
            vehiclePosition.length >= 2,

          track
        },
        200
      );
    } catch (error) {
      console.error(
        "[TRACK BOOKING] failed",
        {
          orderId:
            String(order_id),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          order_id,
          error:
            String(
              error?.message ||
              error
            )
        },
        200
      );
    }
  }
);
/**
 * =========================
 * /status-booking (by order_id OR caller_phone)
 * =========================
 * Accepts:
 * - Direct JSON: { order_id?, caller_phone? }
 * - Vapi tool-calls payload
 *
 * Behavior:
 * - If order_id is provided, fetch status for that order.
 * - Otherwise, resolve the most recent booking by caller_phone.
 * - Check lastOrderByPhone first.
 * - Use booking_index only when BOOKING_INDEX_READ_ENABLED=true.
 */
app.post("/status-booking", async (req, res) => {
  let body;

  try {
    body = parseBodyOnce(req);
  } catch (error) {
    return res.status(400).json({
      ok: false,
      error: "INVALID_JSON_BODY",
      message: String(
        error?.message || error
      )
    });
  }

  const {
    toolCallId,
    args
  } = extractVapiToolCall(body);

  const input =
    toolCallId
      ? args
      : body;

  const caller_phone =
    String(
      input?.caller_phone || ""
    ).trim();

  let order_id =
    String(
      input?.order_id || ""
    ).trim();

  /*
   * Resolve by phone:
   * 1. Check lastOrderByPhone.
   * 2. If missing and reads are enabled,
   *    check booking_index.
   */
  if (!order_id && caller_phone) {
    let rec = null;

    try {
      rec =
        await resolveRecentBookingByPhone(
          caller_phone
        );
    } catch (error) {
      console.error(
        "[BOOKING INDEX] status lookup failed",
        {
          phone:
            maskPhone(
              caller_phone
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "Booking lookup unavailable"
        },
        200
      );
    }

    if (!rec?.orderId) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            "No recent booking found for this phone number"
        },
        200
      );
    }

    order_id =
      String(rec.orderId);
  }

  if (!order_id) {
    return sendVapiOrSimple(
      res,
      toolCallId,
      {
        success: false,
        error:
          "Missing order_id or caller_phone"
      },
      200
    );
  }

  try {
    requireOfficialEnv();

    const jwt =
      await getOfficialTaxiCallerJwt();

    const url = joinUrl(
      TAXICALLER_OFFICIAL_API_BASE_URL,
      `/api/v1/booker/order/${encodeURIComponent(
        order_id
      )}/status`
    );

    const tcRes =
      await fetch(
        url,
        {
          method: "GET",

          headers: {
            accept:
              "application/json",

            authorization:
              `Bearer ${jwt}`
          }
        }
      );

    const text =
      await tcRes.text();

    let data;

    try {
      data =
        JSON.parse(text);
    } catch {
      data = {
        raw: text
      };
    }

    if (!tcRes.ok) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          error:
            `Status error ${tcRes.status}`,
          data
        },
        200
      );
    }

    const order_status =
      data?.order_status ||
      data;

    /*
 * Determine whether the driver has already
 * arrived at the pickup location.
 */
const nodeReports =
  Array.isArray(
    order_status?.node_reports
  )
    ? order_status.node_reports
    : [];

const pickupReport =
  nodeReports.find(
    (node) => node?.seq === 0
  ) || null;

const pickupArrivedAt =
  Number(
    pickupReport?.times?.arrive || 0
  );

const pickupDepartedAt =
  Number(
    pickupReport?.times?.depart || 0
  );

const jobState =
  String(
    order_status?.job?.state || ""
  ).toLowerCase();

const driverAtPickup =
  jobState === "waiting" &&
  pickupArrivedAt > 0 &&
  pickupDepartedAt === 0;

/*
 * Only seq 0 can be used as the pickup ETA.
 * Never use another node as a fallback because
 * seq 1 is normally the destination.
 */
const nodeEtas =
  Array.isArray(
    order_status?.node_etas
  )
    ? order_status.node_etas
    : [];

const pickupEta =
  nodeEtas.find(
    (node) => node?.seq === 0
  ) || null;

let etaSeconds = null;

if (driverAtPickup) {
  etaSeconds = 0;
} else if (pickupEta) {
  const nowSec =
    Math.floor(
      Date.now() / 1000
    );

  if (
    typeof pickupEta?.eta ===
    "number"
  ) {
    etaSeconds =
      Math.max(
        0,
        pickupEta.eta
      );
  } else if (
    typeof pickupEta?.eta
      ?.arrive === "number"
  ) {
    etaSeconds =
      Math.max(
        0,
        pickupEta.eta.arrive -
          nowSec
      );
  } else if (
    typeof pickupEta?.times
      ?.arrive === "number"
  ) {
    etaSeconds =
      Math.max(
        0,
        pickupEta.times.arrive -
          nowSec
      );
  }
}

const etaMinutes =
  typeof etaSeconds === "number"
    ? Math.max(
        0,
        Math.round(
          etaSeconds / 60
        )
      )
    : null;
    
    const hasDriver =
      Boolean(
        order_status?.resource
          ?.driver?.id
      );

    const hasVehicle =
      Boolean(
        order_status?.resource
          ?.vehicle?.id
      );

    return sendVapiOrSimple(
  res,
  toolCallId,
  {
    success: true,
    order_id,
    eta_seconds:
      etaSeconds,
    eta_minutes:
      etaMinutes,
    driver_at_pickup:
      driverAtPickup,
    job_state:
      jobState,
    pickup_arrived_at:
      pickupArrivedAt > 0
        ? pickupArrivedAt
        : null,
    has_driver:
      hasDriver,
    has_vehicle:
      hasVehicle,
    status:
      order_status
  },
  200
);
  } catch (error) {
    console.error(
      "[STATUS BOOKING] failed",
      {
        orderId:
          String(order_id),

        message:
          String(
            error?.message ||
            error
          )
      }
    );

    return sendVapiOrSimple(
      res,
      toolCallId,
      {
        success: false,
        error:
          String(
            error?.message ||
            error
          )
      },
      200
    );
  }
});

// =========================
// /fare-estimate
// =========================
// Input:
// {
//   pickup_address,
//   destination_address,
//   passengers?,
//   customer_phone?
// }
//
// Output:
// {
//   success,
//   fare_amount,
//   fare_display,
//   fare_dollars,
//   fare_cents,
//   fare_speak,
//   currency,
//   eta_minutes,
//   pickup_address,
//   destination_address
// }
app.post(
  "/fare-estimate",
  requireProbeSecret,
  async (req, res) => {
    let body;

    try {
      body =
        parseBodyOnce(req);
    } catch (error) {
      return res
        .status(400)
        .json({
          ok: false,

          error:
            "INVALID_JSON_BODY",

          message:
            String(
              error?.message ||
              error
            )
        });
    }

    const {
      toolCallId,
      args
    } = extractVapiToolCall(
      body
    );

    const input =
      toolCallId
        ? args
        : body;

    const pickup_address =
      String(
        input?.pickup_address ||
        ""
      ).trim();

    const destination_address =
      String(
        input?.destination_address ||
        ""
      ).trim();

    const requestedPassengers =
      Number(
        input?.passengers
      );

    const passengers =
      Number.isFinite(
        requestedPassengers
      )
        ? Math.max(
            1,
            Math.floor(
              requestedPassengers
            )
          )
        : 1;

    const customer_phone =
      String(
        input?.customer_phone ||
        ""
      ).trim() ||
      String(
        input?.caller_phone ||
        ""
      ).trim() ||
      "+10000000000";

    if (
      !pickup_address ||
      !destination_address
    ) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          error:
            "Missing pickup_address or destination_address"
        },
        200
      );
    }

    try {
      requireOfficialEnv();

      const jwt =
        await getOfficialTaxiCallerJwt();

      const googleKey =
        process.env
          .GOOGLE_MAPS_API_KEY;

      if (!googleKey) {
        throw new Error(
          "Missing GOOGLE_MAPS_API_KEY"
        );
      }

      const companyId =
        Number(
          process.env
            .TAXICALLER_COMPANY_ID
        );

      if (
        !Number.isFinite(
          companyId
        )
      ) {
        throw new Error(
          "Missing TAXICALLER_COMPANY_ID"
        );
      }

      const geocodeForFare =
        async (address) => {
          const url =
            "https://maps.googleapis.com/maps/api/geocode/json?" +
            new URLSearchParams({
              address,
              key:
                googleKey
            }).toString();

          const response =
            await fetch(url);

          const data =
            await response.json();

          const result =
            data?.results?.[0];

          const location =
            result?.geometry
              ?.location;

          if (
            !response.ok ||
            data?.status !== "OK" ||
            !location
          ) {
            throw new Error(
              "Could not geocode requested address"
            );
          }

          return {
            lat:
              location.lat,

            lng:
              location.lng,

            formatted:
              result.formatted_address
          };
        };

      const [
        pickup,
        destination
      ] = await Promise.all([
        geocodeForFare(
          pickup_address
        ),

        geocodeForFare(
          destination_address
        )
      ]);

      const toTaxiCallerCoords =
        ({
          lat,
          lng
        }) => [
          Math.round(
            lng * 1e6
          ),

          Math.round(
            lat * 1e6
          )
        ];

      const routesResponse =
        await fetch(
          "https://routes.googleapis.com/directions/v2:computeRoutes",
          {
            method: "POST",

            headers: {
              "Content-Type":
                "application/json",

              "X-Goog-Api-Key":
                googleKey,

              "X-Goog-FieldMask":
                "routes.distanceMeters,routes.duration"
            },

            body:
              JSON.stringify({
                origin: {
                  location: {
                    latLng: {
                      latitude:
                        pickup.lat,

                      longitude:
                        pickup.lng
                    }
                  }
                },

                destination: {
                  location: {
                    latLng: {
                      latitude:
                        destination.lat,

                      longitude:
                        destination.lng
                    }
                  }
                },

                travelMode:
                  "DRIVE",

                routingPreference:
                  "TRAFFIC_UNAWARE"
              })
          }
        );

      const routesText =
        await routesResponse.text();

      let routesData = {};

      try {
        routesData =
          JSON.parse(
            routesText
          );
      } catch {
        routesData = {};
      }

      const route =
        routesData
          ?.routes?.[0];

      const distanceMeters =
        route?.distanceMeters;

      const durationText =
        route?.duration;

      const durationSeconds =
        typeof durationText ===
        "string"
          ? Math.round(
              parseFloat(
                durationText.replace(
                  "s",
                  ""
                )
              )
            )
          : null;

      if (
        !routesResponse.ok ||
        typeof distanceMeters !==
          "number" ||
        !Number.isFinite(
          durationSeconds
        )
      ) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,

            error:
              "GOOGLE_ROUTES_FAILED",

            google_status:
              routesResponse.status
          },
          200
        );
      }

      const nowSeconds =
        Math.floor(
          Date.now() / 1000
        );

      const payload = {
        order: {
          company_id:
            companyId,

          provider_id:
            0,

          items: [
            {
              "@type":
                "passengers",

              seq:
                0,

              passenger: {
                name:
                  "Caller",

                phone:
                  customer_phone,

                email:
                  null
              },

              client_id:
                42,

              account:
                null,

              require: {
                seats:
                  passengers,

                wc:
                  0,

                bags:
                  0
              },

              pay_info: [
                {
                  "@t":
                    0,

                  data:
                    null
                }
              ],

              custom_fields:
                {}
            }
          ],

          route: {
            nodes: [
              {
                actions: [
                  {
                    "@type":
                      "client_action",

                    item_seq:
                      0,

                    action:
                      "in"
                  }
                ],

                location: {
                  name:
                    pickup.formatted,

                  coords:
                    toTaxiCallerCoords(
                      pickup
                    )
                },

                times: {
                  arrive: {
                    target:
                      nowSeconds,

                    latest:
                      0
                  }
                },

                info: {
                  all:
                    ""
                },

                seq:
                  0
              },

              {
                actions: [
                  {
                    "@type":
                      "client_action",

                    item_seq:
                      0,

                    action:
                      "out"
                  }
                ],

                location: {
                  name:
                    destination
                      .formatted,

                  coords:
                    toTaxiCallerCoords(
                      destination
                    )
                },

                times:
                  null,

                info:
                  {},

                seq:
                  1
              }
            ],

            legs: [
              {
                meta: {
                  dist:
                    distanceMeters,

                  est_dur:
                    durationSeconds
                },

                pts:
                  [],

                from_seq:
                  0,

                to_seq:
                  1
              }
            ],

            meta: {
              dist:
                distanceMeters,

              est_dur:
                durationSeconds
            }
          }
        }
      };

      const availabilityUrl =
        joinUrl(
          TAXICALLER_OFFICIAL_API_BASE_URL,
          "/api/v1/booker/availability/order"
        );

      const taxiCallerResponse =
        await fetch(
          availabilityUrl,
          {
            method: "POST",

            headers: {
              accept:
                "application/json",

              "content-type":
                "application/json",

              authorization:
                `Bearer ${jwt}`
            },

            body:
              JSON.stringify(
                payload
              )
          }
        );

      const taxiCallerText =
        await taxiCallerResponse
          .text();

      let taxiCallerData = {};

      try {
        taxiCallerData =
          JSON.parse(
            taxiCallerText
          );
      } catch {
        taxiCallerData = {};
      }

      if (
        !taxiCallerResponse.ok
      ) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,

            error:
              `Availability error ${taxiCallerResponse.status}`
          },
          200
        );
      }

      const slots =
        Array.isArray(
          taxiCallerData
            ?.slots
        )
          ? taxiCallerData
              .slots
          : [];

      const slot =
        slots.find(
          (candidate) =>
            candidate?.fare
              ?.price != null ||
            candidate
              ?.fare_quote
              ?.price != null ||
            candidate
              ?.fare_quote
              ?.amount != null
        ) ||
        slots[0];

      if (!slot) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,

            error:
              "No slot returned"
          },
          200
        );
      }

      console.log(
        "[FARE ESTIMATE] provider fare fields",
        {
          currency:
            slot?.fare
              ?.currency ||
            slot?.fare_quote
              ?.currency ||
            null,

          fare_price:
            slot?.fare
              ?.price ??
            null,

          fare_quote_price:
            slot?.fare_quote
              ?.price ??
            null,

          fare_quote_amount:
            slot?.fare_quote
              ?.amount ??
            null
        }
      );

      const currency =
        slot?.fare
          ?.currency ||
        slot?.fare_quote
          ?.currency ||
        "USD";

      const priceRaw =
        slot?.fare
          ?.price ??
        slot?.fare_quote
          ?.price ??
        null;

      let fareNumber = null;

      if (
        priceRaw != null
      ) {
        const parsedPrice =
          Number(priceRaw);

        if (
          Number.isFinite(
            parsedPrice
          )
        ) {
          // Human-readable prices are already
          // expressed in currency units.
          fareNumber =
            parsedPrice;
        }
      }

      if (fareNumber == null) {
        const amountRaw =
          slot?.fare_quote
            ?.amount;

        if (amountRaw == null) {
          return sendVapiOrSimple(
            res,
            toolCallId,
            {
              success: false,

              error:
                "No fare quote returned"
            },
            200
          );
        }

        const amount =
          Number(amountRaw);

        if (
          !Number.isFinite(
            amount
          )
        ) {
          return sendVapiOrSimple(
            res,
            toolCallId,
            {
              success: false,

              error:
                "Invalid fare amount"
            },
            200
          );
        }

        if (
          currency !== "USD"
        ) {
          return sendVapiOrSimple(
            res,
            toolCallId,
            {
              success: false,

              error:
                "UNSUPPORTED_FARE_CURRENCY_SCALE",

              currency
            },
            200
          );
        }

        // Observed TaxiCaller USD fixed-point scale:
        // 70000 -> $70.00
        // 56000 -> $56.00
        // 82600 -> $82.60
        fareNumber =
          amount / 1000;
      }

      if (
        !Number.isFinite(
          fareNumber
        ) ||
        fareNumber < 0
      ) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: false,

            error:
              "INVALID_FARE_VALUE"
          },
          200
        );
      }

      const totalFareCents =
        Math.round(
          (
            fareNumber +
            Number.EPSILON
          ) * 100
        );

      const fare_dollars =
        Math.floor(
          totalFareCents /
          100
        );

      const fare_cents =
        totalFareCents %
        100;

      const fare_amount =
        totalFareCents /
        100;

      const fare_display =
        `$${fare_dollars}.${String(
          fare_cents
        ).padStart(
          2,
          "0"
        )}`;

      const fare_speak =
        fare_cents === 0
          ? `${fare_dollars} dollars`
          : `${fare_dollars} dollars and ${fare_cents} cents`;

      const etaUnix =
        Number(
          slot?.eta
        );

      const eta_minutes =
        Number.isFinite(
          etaUnix
        )
          ? Math.max(
              0,
              Math.round(
                (
                  etaUnix -
                  nowSeconds
                ) / 60
              )
            )
          : null;

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: true,

          pickup_address:
            pickup.formatted,

          destination_address:
            destination
              .formatted,

          currency,

          eta_minutes,

          fare_amount,

          fare_display,

          fare_dollars,

          fare_cents,

          fare_speak
        },
        200
      );
    } catch (error) {
      console.error(
        "[FARE ESTIMATE] failed",
        {
          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,

          error:
            String(
              error?.message ||
              error
            )
        },
        200
      );
    }
  }
);

/**
 * =========================
 * ETA helpers
 * =========================
 */

function tcPosToLatLng(pos) {
  // TaxiCaller pos: [lngE6, latE6]
  const [lngE6, latE6] = pos;
  return { lat: latE6 / 1e6, lng: lngE6 / 1e6 };
}

async function geocodeAddress(address) {
  const key = process.env.GOOGLE_MAPS_API_KEY;
  if (!key) throw new Error("Missing GOOGLE_MAPS_API_KEY");

  const url =
    "https://maps.googleapis.com/maps/api/geocode/json?address=" +
    encodeURIComponent(address) +
    "&key=" +
    encodeURIComponent(key);

  const r = await fetch(url);
  const data = await r.json();

  if (!r.ok || data.status !== "OK" || !data.results?.[0]) {
    throw new Error(`Geocode failed: ${data.status || r.status}`);
  }

  const loc = data.results[0].geometry.location;
  return { lat: loc.lat, lng: loc.lng, formattedAddress: data.results[0].formatted_address };
}

async function computeEtaMinutesGoogleRoutes(origin, destination) {
  const key = process.env.GOOGLE_MAPS_API_KEY;
  if (!key) throw new Error("Missing GOOGLE_MAPS_API_KEY");

  const r = await fetch("https://routes.googleapis.com/directions/v2:computeRoutes", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Goog-Api-Key": key,
      "X-Goog-FieldMask": "routes.duration"
    },
    body: JSON.stringify({
      origin: { location: { latLng: { latitude: origin.lat, longitude: origin.lng } } },
      destination: { location: { latLng: { latitude: destination.lat, longitude: destination.lng } } },
      routingPreference: "TRAFFIC_AWARE"
    })
  });

  const data = await r.json();
  if (!r.ok || !data.routes?.[0]?.duration) {
    throw new Error(`Routes failed: ${r.status} ${JSON.stringify(data)}`);
  }

  // duration e.g. "123s"
  const seconds = parseInt(String(data.routes[0].duration).replace("s", ""), 10);
  return Math.max(1, Math.round(seconds / 60));
}

/**
 * =========================
 * /customer-memory
 * =========================
 * Consulta las 8 direcciones únicas más recientes,
 * derivadas de hasta 25 viajes confirmados.
 * Protegido mediante x-probe-secret.
 */
app.post(
  "/customer-memory",
  requireProbeSecret,
  async (req, res) => {
    let body;

    try {
      body = parseBodyOnce(req);
    } catch (error) {
      return res.status(400).json({
        ok: false,
        error: "INVALID_JSON_BODY",
        message: String(
          error?.message || error
        )
      });
    }

    const {
      toolCallId,
      args
    } = extractVapiToolCall(body);

    const input = toolCallId
      ? args
      : body;

    const caller_phone = String(
      input?.caller_phone ||
      input?.customer_phone ||
      input?.phone ||
      ""
    ).trim();

    if (!isLikelyE164(caller_phone)) {
      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          found: false,
          last_trip: null,
          recent_trips: [],
          recent_addresses: [],
          error:
            "Phone must be E.164"
        },
        200
      );
    }

    try {
      const supabase =
        getSupabaseAdmin();

      const {
        data: customer,
        error: customerError
      } = await supabase
        .from("customers")
        .select("id")
        .eq(
          "phone_e164",
          caller_phone
        )
        .maybeSingle();

      if (customerError) {
        throw customerError;
      }

      if (!customer) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: true,
            found: false,
            last_trip: null,
            recent_trips: [],
            recent_addresses: []
          },
          200
        );
      }

      const {
        data: trips,
        error: tripError
      } = await supabase
        .from("trips")
        .select(
          [
            "external_booking_id",
            "pickup_location_id",
            "destination_location_id",
            "created_at"
          ].join(",")
        )
        .eq(
          "customer_id",
          customer.id
        )
        .eq(
          "status",
          "confirmed"
        )
        .order(
          "created_at",
          {
            ascending: false
          }
        )
        .limit(25);

      if (tripError) {
        throw tripError;
      }

      const confirmedTrips =
        Array.isArray(trips)
          ? trips
          : [];

      if (
        confirmedTrips.length === 0
      ) {
        return sendVapiOrSimple(
          res,
          toolCallId,
          {
            success: true,
            found: true,
            last_trip: null,
            recent_trips: [],
            recent_addresses: []
          },
          200
        );
      }

      const locationIds = [
        ...new Set(
          confirmedTrips
            .flatMap((trip) => [
              trip.pickup_location_id,
              trip.destination_location_id
            ])
            .filter(Boolean)
        )
      ];

      let locations = [];

      if (locationIds.length > 0) {
        const {
          data: locationData,
          error: locationError
        } = await supabase
          .from(
            "customer_locations"
          )
          .select(
            [
              "id",
              "formatted_address",
              "latitude",
              "longitude"
            ].join(",")
          )
          .in(
            "id",
            locationIds
          );

        if (locationError) {
          throw locationError;
        }

        locations =
          Array.isArray(locationData)
            ? locationData
            : [];
      }

      const locationById =
        new Map(
          locations.map(
            (location) => [
              location.id,
              location
            ]
          )
        );

      const formatLocation = (
        locationId
      ) => {
        if (!locationId) {
          return null;
        }

        const location =
          locationById.get(
            locationId
          );

        if (!location) {
          return null;
        }

        return {
          address:
            location.formatted_address,

          lat:
            location.latitude == null
              ? null
              : Number(
                  location.latitude
                ),

          lon:
            location.longitude == null
              ? null
              : Number(
                  location.longitude
                )
        };
      };

      const allTrips =
        confirmedTrips.map(
          (trip) => ({
            booking_id:
              trip.external_booking_id,

            created_at:
              trip.created_at,

            pickup:
              formatLocation(
                trip.pickup_location_id
              ),

            destination:
              formatLocation(
                trip.destination_location_id
              )
          })
        );

      const recentTrips =
        allTrips.slice(0, 8);

      const recentAddresses = [];
      const seenAddresses =
        new Set();

      for (const trip of allTrips) {
        const tripLocations = [
          trip.pickup,
          trip.destination
        ];

        for (
          const location
          of tripLocations
        ) {
          if (
            !location ||
            !location.address
          ) {
            continue;
          }

          const normalizedAddress =
            location.address
              .trim()
              .toLowerCase();

          if (
            seenAddresses.has(
              normalizedAddress
            )
          ) {
            continue;
          }

          seenAddresses.add(
            normalizedAddress
          );

          recentAddresses.push({
            address:
              location.address,
            lat:
              location.lat,
            lon:
              location.lon
          });

          if (
            recentAddresses.length >= 8
          ) {
            break;
          }
        }

        if (
          recentAddresses.length >= 8
        ) {
          break;
        }
      }

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: true,
          found: true,

          last_trip:
            recentTrips[0] || null,

          recent_trips:
            recentTrips,

          recent_addresses:
            recentAddresses
        },
        200
      );
    } catch (error) {
      console.error(
        "[CUSTOMER MEMORY] lookup failed",
        {
          phone:
            maskPhone(
              caller_phone
            ),

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return sendVapiOrSimple(
        res,
        toolCallId,
        {
          success: false,
          found: false,
          last_trip: null,
          recent_trips: [],
          recent_addresses: [],
          error:
            "Customer memory unavailable"
        },
        200
      );
    }
  }
);
function getEasternClockContext() {
  const parts =
    new Intl.DateTimeFormat(
      "en-CA",
      {
        timeZone:
          "America/New_York",

        year:
          "numeric",

        month:
          "2-digit",

        day:
          "2-digit",

        hour:
          "2-digit",

        minute:
          "2-digit",

        second:
          "2-digit",

        hourCycle:
          "h23"
      }
    ).formatToParts(
      new Date()
    );

  const values =
    Object.fromEntries(
      parts.map(
        (part) => [
          part.type,
          part.value
        ]
      )
    );

  return {
    date:
      `${values.year}-${values.month}-${values.day}`,

    time:
      `${values.hour}:${values.minute}:${values.second}`,

    timezone:
      "America/New_York"
  };
}
function formatScheduledDateTime({
  scheduledAt,
  timeZone =
    SCHEDULED_BOOKING_TIME_ZONE
}) {
  const timestampMs =
    Date.parse(
      String(
        scheduledAt || ""
      )
    );

  if (
    !Number.isFinite(
      timestampMs
    )
  ) {
    throw new Error(
      "Invalid scheduled_at"
    );
  }

  const parts =
    Object.fromEntries(
      new Intl.DateTimeFormat(
        "en-CA",
        {
          timeZone,

          year:
            "numeric",

          month:
            "2-digit",

          day:
            "2-digit",

          hour:
            "2-digit",

          minute:
            "2-digit",

          weekday:
            "long",

          hourCycle:
            "h23"
        }
      )
        .formatToParts(
          new Date(
            timestampMs
          )
        )
        .map(
          (part) => [
            part.type,
            part.value
          ]
        )
    );

  return {
    local_date:
      `${parts.year}-${parts.month}-${parts.day}`,

    local_time:
      `${parts.hour}:${parts.minute}`,

    local_weekday:
      String(
        parts.weekday || ""
      ).toLowerCase(),

    timezone:
      timeZone
  };
}
function parseLocalTimeHHMM(
  localTime
) {
  const raw =
    String(
      localTime || ""
    ).trim();

  const match =
    /^([01]\d|2[0-3]):([0-5]\d)$/
      .exec(raw);

  if (!match) {
    throw new Error(
      "local_time must use 24-hour HH:mm format"
    );
  }

  return {
    hour:
      Number(match[1]),

    minute:
      Number(match[2]),

    normalized:
      `${match[1]}:${match[2]}`
  };
}

function addDaysToIsoDate(
  isoDate,
  days
) {
  const match =
    /^(\d{4})-(\d{2})-(\d{2})$/
      .exec(
        String(
          isoDate || ""
        )
      );

  if (!match) {
    throw new Error(
      "Invalid ISO calendar date"
    );
  }

  const date =
    new Date(
      Date.UTC(
        Number(match[1]),
        Number(match[2]) - 1,
        Number(match[3])
      )
    );

  date.setUTCDate(
    date.getUTCDate() +
    Number(days)
  );

  return date
    .toISOString()
    .slice(0, 10);
}

const WEEKDAY_TO_INDEX =
  Object.freeze({
    sunday: 0,
    monday: 1,
    tuesday: 2,
    wednesday: 3,
    thursday: 4,
    friday: 5,
    saturday: 6
  });

function getNextWeekdayDate(
  currentEasternDate,
  startWeekday
) {
  const match =
    /^(\d{4})-(\d{2})-(\d{2})$/
      .exec(
        String(
          currentEasternDate ||
          ""
        )
      );

  if (!match) {
    throw new Error(
      "Invalid current Eastern date"
    );
  }

  const weekday =
    String(
      startWeekday || ""
    )
      .trim()
      .toLowerCase();

  if (
    !Object.prototype
      .hasOwnProperty.call(
        WEEKDAY_TO_INDEX,
        weekday
      )
  ) {
    throw new Error(
      "Invalid start_weekday"
    );
  }

  const currentDate =
    new Date(
      Date.UTC(
        Number(match[1]),
        Number(match[2]) - 1,
        Number(match[3])
      )
    );

  const currentWeekday =
    currentDate.getUTCDay();

  const targetWeekday =
    WEEKDAY_TO_INDEX[
      weekday
    ];

  /*
   * Always choose the next future occurrence.
   * If today is the requested weekday,
   * choose that weekday seven days later.
   */
  let daysUntilTarget =
    (
      targetWeekday -
      currentWeekday +
      7
    ) % 7;

  if (daysUntilTarget === 0) {
    daysUntilTarget = 7;
  }

  return addDaysToIsoDate(
    currentEasternDate,
    daysUntilTarget
  );
}

function zonedLocalDateTimeToUtc({
  localDate,
  localTime,
  timeZone
}) {
  const dateMatch =
    /^(\d{4})-(\d{2})-(\d{2})$/
      .exec(
        String(
          localDate || ""
        )
      );

  if (!dateMatch) {
    throw new Error(
      "localDate must use YYYY-MM-DD"
    );
  }

  const parsedTime =
    parseLocalTimeHHMM(
      localTime
    );

  const targetParts = {
    year:
      Number(dateMatch[1]),

    month:
      Number(dateMatch[2]),

    day:
      Number(dateMatch[3]),

    hour:
      parsedTime.hour,

    minute:
      parsedTime.minute,

    second:
      0
  };

  const targetAsUtc =
    Date.UTC(
      targetParts.year,
      targetParts.month - 1,
      targetParts.day,
      targetParts.hour,
      targetParts.minute,
      targetParts.second
    );

  const formatter =
    new Intl.DateTimeFormat(
      "en-CA",
      {
        timeZone,

        year:
          "numeric",

        month:
          "2-digit",

        day:
          "2-digit",

        hour:
          "2-digit",

        minute:
          "2-digit",

        second:
          "2-digit",

        hourCycle:
          "h23"
      }
    );

  const getDisplayedParts = (
    timestampMs
  ) => {
    const parts =
      Object.fromEntries(
        formatter
          .formatToParts(
            new Date(
              timestampMs
            )
          )
          .map(
            (part) => [
              part.type,
              part.value
            ]
          )
      );

    return {
      year:
        Number(parts.year),

      month:
        Number(parts.month),

      day:
        Number(parts.day),

      hour:
        Number(parts.hour),

      minute:
        Number(parts.minute),

      second:
        Number(parts.second)
    };
  };

  /*
   * Start with the local components interpreted
   * as UTC, then iteratively correct them until
   * Intl displays the desired local components
   * in America/New_York.
   */
  let candidateMs =
    targetAsUtc;

  for (
    let attempt = 0;
    attempt < 4;
    attempt += 1
  ) {
    const displayed =
      getDisplayedParts(
        candidateMs
      );

    const displayedAsUtc =
      Date.UTC(
        displayed.year,
        displayed.month - 1,
        displayed.day,
        displayed.hour,
        displayed.minute,
        displayed.second
      );

    const correctionMs =
      targetAsUtc -
      displayedAsUtc;

    candidateMs +=
      correctionMs;

    if (
      correctionMs === 0
    ) {
      break;
    }
  }

  const verified =
    getDisplayedParts(
      candidateMs
    );

  const matchesRequestedTime =
    verified.year ===
      targetParts.year &&
    verified.month ===
      targetParts.month &&
    verified.day ===
      targetParts.day &&
    verified.hour ===
      targetParts.hour &&
    verified.minute ===
      targetParts.minute;

  if (
    !matchesRequestedTime
  ) {
    throw new Error(
      "The requested local time is invalid in America/New_York"
    );
  }

  return {
    utcMs:
      candidateMs,

    iso:
      new Date(
        candidateMs
      ).toISOString(),

    unixSeconds:
      Math.floor(
        candidateMs / 1000
      ),

    localDate,

    localTime:
      parsedTime.normalized,

    timezone:
      timeZone
  };
}
/**
 * =========================
 * /current-eastern-time
 * =========================
 * Returns the authoritative current date
 * and time for America/New_York.
 */
app.post(
  "/current-eastern-time",
  (req, res) => {
    let body;

    try {
      body =
        parseBodyOnce(req);
    } catch (error) {
      return res
        .status(400)
        .json({
          ok: false,
          error:
            "INVALID_JSON_BODY",
          message:
            String(
              error?.message ||
              error
            )
        });
    }

    const {
      toolCallId
    } = extractVapiToolCall(
      body
    );

    const easternClock =
      getEasternClockContext();

    return sendVapiOrSimple(
      res,
      toolCallId,
      {
        success: true,

        current_local_date:
          easternClock.date,

        current_local_time:
          easternClock.time,

        timezone:
          easternClock.timezone
      },
      200
    );
  }
);
/**
 * =========================
 * /vapi/assistant-request
 * =========================
 * Selects Sarah for inbound calls.
 */
app.post(
  "/vapi/assistant-request",
  requireProbeSecret,
  (req, res) => {
    let body;

    try {
      body =
        parseBodyOnce(req);
    } catch {
      return res
        .status(400)
        .json({
          error:
            "INVALID_JSON_BODY"
        });
    }

    if (
      body?.message?.type !==
      "assistant-request"
    ) {
      return res
        .status(400)
        .json({
          error:
            "Expected assistant-request"
        });
    }

    const assistantId =
      String(
        process.env
          .SARAH_ASSISTANT_ID ||
        ""
      ).trim();

    if (!assistantId) {
      return res
        .status(500)
        .json({
          error:
            "Missing SARAH_ASSISTANT_ID"
        });
    }

    return res
      .status(200)
      .json({
        assistantId
      });
  }
);
/**
 * =========================
 * /slack/interactions
 * =========================
 * Receives signed Slack button
 * interactions and updates complaint
 * status in Supabase.
 */
app.post(
  "/slack/interactions",
  (req, res) => {
    const verification =
      verifySlackSignature(req);

    if (!verification.valid) {
      console.warn(
        "[SLACK INTERACTION] rejected",
        {
          reason:
            verification.reason,

          hasTimestamp:
            Boolean(
              req.header(
                "x-slack-request-timestamp"
              )
            ),

          hasSignature:
            Boolean(
              req.header(
                "x-slack-signature"
              )
            )
        }
      );

      return res
        .status(401)
        .send("Unauthorized");
    }

    let payload;

    try {
      payload =
        parseSlackInteraction(
          req
        );
    } catch (error) {
      console.warn(
        "[SLACK INTERACTION] invalid payload",
        {
          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return res
        .status(400)
        .send(
          "Invalid payload"
        );
    }

    if (
      payload?.type !==
      "block_actions"
    ) {
      return res
        .status(200)
        .send();
    }

    /*
     * Slack requires acknowledgment
     * within three seconds.
     */
    res
      .status(200)
      .send();

    void handleSlackInteraction(
  payload
).catch(
      (error) => {
        console.error(
          "[SLACK INTERACTION] failed",
          {
            message:
              String(
                error?.message ||
                error
              )
          }
        );
      }
    );
  }
);
/**
 * =========================
 * /vapi/end-of-call
 * =========================
 * Receives Vapi end-of-call reports,
 * verifies the HMAC signature, and
 * processes lost property reports or
 * customer complaints.
 *
 * Lost property takes precedence so one
 * call does not create two operational
 * cases.
 */
app.post(
  "/vapi/end-of-call",
  async (req, res) => {
    const verification =
      verifyVapiHmac(req);

    if (!verification.valid) {
      console.warn(
        "[VAPI END OF CALL] rejected",
        {
          reason:
            verification.reason,

          hasTimestamp:
            Boolean(
              req.header(
                "x-timestamp"
              )
            ),

          hasSignature:
            Boolean(
              req.header(
                "x-signature"
              )
            )
        }
      );

      return res
        .status(401)
        .json({
          success:
            false,

          error:
            "INVALID_WEBHOOK_SIGNATURE"
        });
    }

    let body;

    try {
      /*
       * Verify HMAC before parsing.
       * HMAC must use the untouched
       * request body.
       */
      body =
        parseBodyOnce(req);
    } catch (error) {
      console.warn(
        "[VAPI END OF CALL] invalid JSON",
        {
          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return res
        .status(400)
        .json({
          success:
            false,

          error:
            "INVALID_JSON_BODY"
        });
    }

    const message =
      body?.message;

    if (
      message?.type !==
      "end-of-call-report"
    ) {
      return res
        .status(200)
        .json({
          success:
            true,

          ignored:
            true,

          reason:
            "UNSUPPORTED_MESSAGE_TYPE"
        });
    }

    const callId =
      String(
        message?.call?.id ||
        ""
      ).trim();

    const structuredOutputs =
      message?.artifact
        ?.structuredOutputs ||
      {};

    /**
     * =========================
     * LOST PROPERTY
     * =========================
     * Process this before complaints.
     */
    const lostProperty =
      getLostPropertyOutput(
        structuredOutputs
      );

    if (
      lostProperty
        ?.lost_property_detected ===
      true
    ) {
      try {
        const slackResult =
          await sendLostPropertyToSlack({
            lostProperty,
            message
          });

        console.log(
          "[VAPI END OF CALL] Lost property notification processed",
          {
            callId:
              callId || null,

            caseNumber:
              slackResult
                .caseRecord
                ?.case_number ||
              null,

            itemCategory:
              lostProperty
                .item_category ||
              null,

            callbackRequested:
              lostProperty
                .callback_requested ===
              true,

            slackStatus:
              slackResult.status,

            sent:
              slackResult.sent,

            deduplicated:
              slackResult
                .deduplicated
          }
        );

        return res
          .status(200)
          .json({
            success:
              true,

            lost_property_detected:
              true,

            complaint_detected:
              false,

            case_number:
              slackResult
                .caseRecord
                ?.case_number ||
              null,

            slack_notification_sent:
              Boolean(
                slackResult.sent ||
                slackResult
                  .deduplicated
              ),

            deduplicated:
              Boolean(
                slackResult
                  .deduplicated
              )
          });
      } catch (error) {
        console.error(
          "[VAPI END OF CALL] Lost property notification failed",
          {
            callId:
              callId || null,

            message:
              String(
                error?.message ||
                error
              )
          }
        );

        return res
          .status(502)
          .json({
            success:
              false,

            lost_property_detected:
              true,

            complaint_detected:
              false,

            slack_notification_sent:
              false,

            error:
              "LOST_PROPERTY_NOTIFICATION_FAILED"
          });
      }
    }

    /**
     * =========================
     * CUSTOMER COMPLAINT
     * =========================
     * Only reached when no lost property
     * report was detected.
     */
    const complaint =
      getComplaintOutput(
        structuredOutputs
      );

    if (!complaint) {
      console.log(
        "[VAPI END OF CALL] no operational report found",
        {
          callId:
            callId || null,

          hasLostPropertyOutput:
            Boolean(
              lostProperty
            ),

          hasComplaintOutput:
            false
        }
      );

      return res
        .status(200)
        .json({
          success:
            true,

          lost_property_detected:
            false,

          complaint_detected:
            false,

          reason:
            "OPERATIONAL_OUTPUT_NOT_FOUND"
        });
    }

    if (
      complaint
        .complaint_detected !==
      true
    ) {
      console.log(
        "[VAPI END OF CALL] no complaint or lost property detected",
        {
          callId:
            callId || null
        }
      );

      return res
        .status(200)
        .json({
          success:
            true,

          lost_property_detected:
            false,

          complaint_detected:
            false
        });
    }

    try {
      const slackResult =
        await sendComplaintToSlack({
          complaint,
          message
        });

      console.log(
        "[VAPI END OF CALL] Slack complaint notification processed",
        {
          callId:
            callId || null,

          caseNumber:
            slackResult
              .caseRecord
              ?.case_number ||
            null,

          category:
            complaint.category ||
            null,

          severity:
            complaint.severity ||
            null,

          slackStatus:
            slackResult.status,

          sent:
            slackResult.sent,

          deduplicated:
            slackResult
              .deduplicated
        }
      );

      return res
        .status(200)
        .json({
          success:
            true,

          lost_property_detected:
            false,

          complaint_detected:
            true,

          case_number:
            slackResult
              .caseRecord
              ?.case_number ||
            null,

          slack_notification_sent:
            Boolean(
              slackResult.sent ||
              slackResult
                .deduplicated
            ),

          deduplicated:
            Boolean(
              slackResult
                .deduplicated
            )
        });
    } catch (error) {
      /*
       * Returning HTTP 502 lets the
       * delivery failure appear in
       * Vapi webhook logs.
       */
      console.error(
        "[VAPI END OF CALL] Slack complaint notification failed",
        {
          callId:
            callId || null,

          message:
            String(
              error?.message ||
              error
            )
        }
      );

      return res
        .status(502)
        .json({
          success:
            false,

          lost_property_detected:
            false,

          complaint_detected:
            true,

          slack_notification_sent:
            false,

          error:
            "SLACK_COMPLAINT_NOTIFICATION_FAILED"
        });
    }
  }
);
/**
 * =========================
 * START SERVER
 * =========================
 */
const PORT =
  Number(
    process.env.PORT || 3000
  );

app.listen(
  PORT,
  () =>
    console.log(
      `Listening on ${PORT}`
    )
);
