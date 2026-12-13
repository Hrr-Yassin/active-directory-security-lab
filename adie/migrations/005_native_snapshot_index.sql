CREATE INDEX records_native_snapshot ON records (organization, project, tag, version DESC)
    WHERE kind = 'snapshot' AND json_extract(payload, '$.mode') = 'native'
      AND json_extract(payload, '$.domain') <> '';
