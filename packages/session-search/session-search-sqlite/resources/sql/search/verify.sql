-- Verify each candidate once, only after confirming at least one matching Session owns or inherits it.
WITH matched AS MATERIALIZED (
  SELECT s.session_key, s.session_id, s.cwd, s.created_at, s.parent_session, d.doc_id, d.seq, d.time, d.field, d.text
  FROM (SELECT value AS doc_id FROM json_each(?)) AS w
  CROSS JOIN docs AS d ON d.doc_id = w.doc_id
  CROSS JOIN paths AS p ON p.owner = d.owner AND d.seq < p.end_seq
  CROSS JOIN sessions AS s ON s.session_key = p.session_key
  WHERE d.field IN (SELECT value FROM json_each(?))/*ranges*/ AND /*sessions*/),
scored AS MATERIALIZED (
  SELECT doc_id, search_score(text, field) AS score
  FROM matched
  GROUP BY doc_id)
SELECT m.session_key, m.session_id, m.cwd, m.created_at, m.parent_session, m.doc_id, m.seq, m.time, m.field, sc.score
FROM matched AS m
JOIN scored AS sc ON sc.doc_id = m.doc_id
WHERE sc.score >= 0;
