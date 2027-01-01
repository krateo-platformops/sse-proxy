-- plain
SELECT
    toUnixTimestamp(Timestamp)                                                      AS ts_unix,
    ifNull(LogAttributes['krateo.io/composition-id'], '')                           AS composition_id,
    ifNull(LogAttributes['krateo.io/composition-name'], '')                         AS composition_name,
    ifNull(LogAttributes['krateo.io/composition-namespace'], '')                    AS composition_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'apiVersion'), '')   AS obj_apiversion,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'name'), '')         AS obj_name,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'namespace'), '')    AS obj_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'uid'), '')          AS obj_uid,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'kind'), '')         AS obj_kind,
    ifNull(JSONExtractString(Body, 'object', 'reason'), '')                         AS reason,
    ifNull(JSONExtractString(Body, 'object', 'message'), '')                        AS message,
    ifNull(JSONExtractString(Body, 'object', 'type'), 'Normal')                     AS type,
    coalesce(
        nullIf(JSONExtractString(Body, 'object', 'eventTime'), ''),
        nullIf(JSONExtractString(Body, 'object', 'lastTimestamp'), ''),
        formatDateTime(toDateTime(Timestamp), '%Y-%m-%dT%H:%i:%SZ', 'UTC')
    )                                                                                AS event_time,
    ifNull(JSONExtractString(Body, 'object', 'source', 'component'), '')            AS source_component
FROM otel_logs
WHERE ResourceAttributes['telemetry.source'] = 'k8s-events'
  AND JSONExtractString(Body, 'object', 'reason') != ''
  AND TimestampTime >= toDateTime({since:Int64})
  AND Timestamp >= toDateTime64({since:Int64}, 9)
ORDER BY Timestamp DESC
LIMIT {limit:UInt32}
FORMAT JSONEachRow
-- composition
SELECT
    toUnixTimestamp(Timestamp)                                                      AS ts_unix,
    ifNull(LogAttributes['krateo.io/composition-id'], '')                           AS composition_id,
    ifNull(LogAttributes['krateo.io/composition-name'], '')                         AS composition_name,
    ifNull(LogAttributes['krateo.io/composition-namespace'], '')                    AS composition_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'apiVersion'), '')   AS obj_apiversion,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'name'), '')         AS obj_name,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'namespace'), '')    AS obj_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'uid'), '')          AS obj_uid,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'kind'), '')         AS obj_kind,
    ifNull(JSONExtractString(Body, 'object', 'reason'), '')                         AS reason,
    ifNull(JSONExtractString(Body, 'object', 'message'), '')                        AS message,
    ifNull(JSONExtractString(Body, 'object', 'type'), 'Normal')                     AS type,
    coalesce(
        nullIf(JSONExtractString(Body, 'object', 'eventTime'), ''),
        nullIf(JSONExtractString(Body, 'object', 'lastTimestamp'), ''),
        formatDateTime(toDateTime(Timestamp), '%Y-%m-%dT%H:%i:%SZ', 'UTC')
    )                                                                                AS event_time,
    ifNull(JSONExtractString(Body, 'object', 'source', 'component'), '')            AS source_component
FROM otel_logs
WHERE ResourceAttributes['telemetry.source'] = 'k8s-events'
  AND JSONExtractString(Body, 'object', 'reason') != ''
  AND LogAttributes['krateo.io/composition-id'] = {composition_id:String}
  AND TimestampTime >= toDateTime({since:Int64})
  AND Timestamp >= toDateTime64({since:Int64}, 9)
ORDER BY Timestamp DESC
LIMIT {limit:UInt32}
FORMAT JSONEachRow
-- scoped
SELECT
    toUnixTimestamp(Timestamp)                                                      AS ts_unix,
    ifNull(LogAttributes['krateo.io/composition-id'], '')                           AS composition_id,
    ifNull(LogAttributes['krateo.io/composition-name'], '')                         AS composition_name,
    ifNull(LogAttributes['krateo.io/composition-namespace'], '')                    AS composition_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'apiVersion'), '')   AS obj_apiversion,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'name'), '')         AS obj_name,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'namespace'), '')    AS obj_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'uid'), '')          AS obj_uid,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'kind'), '')         AS obj_kind,
    ifNull(JSONExtractString(Body, 'object', 'reason'), '')                         AS reason,
    ifNull(JSONExtractString(Body, 'object', 'message'), '')                        AS message,
    ifNull(JSONExtractString(Body, 'object', 'type'), 'Normal')                     AS type,
    coalesce(
        nullIf(JSONExtractString(Body, 'object', 'eventTime'), ''),
        nullIf(JSONExtractString(Body, 'object', 'lastTimestamp'), ''),
        formatDateTime(toDateTime(Timestamp), '%Y-%m-%dT%H:%i:%SZ', 'UTC')
    )                                                                                AS event_time,
    ifNull(JSONExtractString(Body, 'object', 'source', 'component'), '')            AS source_component
FROM otel_logs
WHERE ResourceAttributes['telemetry.source'] = 'k8s-events'
  AND JSONExtractString(Body, 'object', 'reason') != ''
  AND ResourceAttributes['k8s.namespace.name'] IN {namespaces:Array(String)}
  AND JSONExtractString(Body, 'object', 'involvedObject', 'namespace') IN {namespaces:Array(String)}
  AND TimestampTime >= toDateTime({min_since:Int64})
  AND Timestamp >= toDateTime64({min_since:Int64}, 9)
  AND arrayExists((n, s) -> JSONExtractString(Body, 'object', 'involvedObject', 'namespace') = n AND Timestamp >= toDateTime64(s, 9), {namespaces:Array(String)}, {sinces:Array(Int64)})
  AND TimestampTime >= toDateTime({since:Int64})
  AND Timestamp >= toDateTime64({since:Int64}, 9)
ORDER BY Timestamp DESC
LIMIT {limit:UInt32}
FORMAT JSONEachRow
-- composition, scoped
SELECT
    toUnixTimestamp(Timestamp)                                                      AS ts_unix,
    ifNull(LogAttributes['krateo.io/composition-id'], '')                           AS composition_id,
    ifNull(LogAttributes['krateo.io/composition-name'], '')                         AS composition_name,
    ifNull(LogAttributes['krateo.io/composition-namespace'], '')                    AS composition_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'apiVersion'), '')   AS obj_apiversion,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'name'), '')         AS obj_name,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'namespace'), '')    AS obj_namespace,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'uid'), '')          AS obj_uid,
    ifNull(JSONExtractString(Body, 'object', 'involvedObject', 'kind'), '')         AS obj_kind,
    ifNull(JSONExtractString(Body, 'object', 'reason'), '')                         AS reason,
    ifNull(JSONExtractString(Body, 'object', 'message'), '')                        AS message,
    ifNull(JSONExtractString(Body, 'object', 'type'), 'Normal')                     AS type,
    coalesce(
        nullIf(JSONExtractString(Body, 'object', 'eventTime'), ''),
        nullIf(JSONExtractString(Body, 'object', 'lastTimestamp'), ''),
        formatDateTime(toDateTime(Timestamp), '%Y-%m-%dT%H:%i:%SZ', 'UTC')
    )                                                                                AS event_time,
    ifNull(JSONExtractString(Body, 'object', 'source', 'component'), '')            AS source_component
FROM otel_logs
WHERE ResourceAttributes['telemetry.source'] = 'k8s-events'
  AND JSONExtractString(Body, 'object', 'reason') != ''
  AND LogAttributes['krateo.io/composition-id'] = {composition_id:String}
  AND ResourceAttributes['k8s.namespace.name'] IN {namespaces:Array(String)}
  AND JSONExtractString(Body, 'object', 'involvedObject', 'namespace') IN {namespaces:Array(String)}
  AND TimestampTime >= toDateTime({min_since:Int64})
  AND Timestamp >= toDateTime64({min_since:Int64}, 9)
  AND arrayExists((n, s) -> JSONExtractString(Body, 'object', 'involvedObject', 'namespace') = n AND Timestamp >= toDateTime64(s, 9), {namespaces:Array(String)}, {sinces:Array(Int64)})
  AND TimestampTime >= toDateTime({since:Int64})
  AND Timestamp >= toDateTime64({since:Int64}, 9)
ORDER BY Timestamp DESC
LIMIT {limit:UInt32}
FORMAT JSONEachRow
