-- Synthetic data centre for the browser suite. Test databases only: organization "lab-one", after boards-seed.sql.
-- Invented: a mains failure, one UPS on battery, and two devices of the racks it feeds without contact.
DO $$
DECLARE o uuid := (SELECT id FROM organizations WHERE slug = 'lab-one'); room uuid := gen_random_uuid(); src uuid := gen_random_uuid();
  mains uuid := gen_random_uuid(); ups uuid; pdu uuid; rack uuid; ac uuid; feed uuid[]; i int; a record;
BEGIN
  INSERT INTO dc_rooms (org_id, id, name) VALUES (o, room, 'Asosiy zal');
  INSERT INTO dc_sources (org_id, id, name, protocol, synthetic, last_ok_at) VALUES (o, src, 'Simulyator', 'webhook', true, now());
  INSERT INTO dc_equipment (org_id, id, room_id, kind, name, meters) VALUES (o, mains, room, 'utility', 'Shahar elektri', 'facility');
  INSERT INTO dc_points (org_id, equipment_id, metric, source_id, address, low_critical, value, at) VALUES (o, mains, 'mains_present', src, '{"key":"m"}', 0, 0, now()), (o, mains, 'power', src, '{"key":"p"}', NULL, 21.4, now());
  FOR i IN 1..2 LOOP
    ups := gen_random_uuid(); feed := feed || ups;
    INSERT INTO dc_equipment (org_id, id, room_id, kind, name) VALUES (o, ups, room, 'ups', 'UPS-' || chr(64 + i));
    INSERT INTO dc_points (org_id, equipment_id, metric, source_id, address, high_critical, value, at) VALUES (o, ups, 'on_battery', src, jsonb_build_object('key', 'b' || i), 1, 2 - i, now()), (o, ups, 'battery_charge', src, jsonb_build_object('key', 'c' || i), NULL, 44 + i * 25, now());
    INSERT INTO twin_links (org_id, id, source_id, target_id, evidence, confidence) VALUES (o, gen_random_uuid(), ups, mains, 'power feed', 95);
    ac := gen_random_uuid(); INSERT INTO dc_equipment (org_id, id, room_id, kind, name) VALUES (o, ac, room, 'precision_ac', 'AC-' || i);
    INSERT INTO dc_points (org_id, equipment_id, metric, source_id, address, value, at) VALUES (o, ac, 'cooling_running', src, jsonb_build_object('key', 'a' || i), 1, now());
  END LOOP;
  FOR i IN 1..4 LOOP
    rack := gen_random_uuid(); pdu := gen_random_uuid();
    INSERT INTO dc_racks (org_id, id, room_id, name, units, max_kw) VALUES (o, rack, room, 'R' || i, 42, 8);
    INSERT INTO dc_equipment (org_id, id, room_id, rack_id, kind, name, meters) VALUES (o, pdu, room, rack, 'pdu', 'PDU-' || i, 'it');
    INSERT INTO dc_points (org_id, equipment_id, metric, source_id, address, value, at) VALUES (o, pdu, 'power', src, jsonb_build_object('key', 'w' || i), 1.5 + i, now());
    INSERT INTO twin_links (org_id, id, source_id, target_id, evidence, confidence) VALUES (o, gen_random_uuid(), pdu, feed[1 + (i % 2)], 'power feed', 95);
  END LOOP;
  FOR a IN SELECT x.id, row_number() OVER (ORDER BY x.name) AS n FROM assets x WHERE x.org_id = o AND x.kind <> 'other' LOOP
    INSERT INTO dc_rack_items (org_id, rack_id, asset_id, position, height)
      SELECT o, r.id, a.id, 1 + 3 * ((a.n - 1) / 4), 2 FROM dc_racks r WHERE r.org_id = o AND r.name = 'R' || (1 + (a.n - 1) % 4);
  END LOOP;
  INSERT INTO dc_alarms (org_id, id, equipment_id, metric, severity, value, opened_at, origin) VALUES
    (o, gen_random_uuid(), mains, 'mains_present', 'critical', 0, now() - interval '9 minutes', 'synthetic'), (o, gen_random_uuid(), feed[1], 'on_battery', 'critical', 1, now() - interval '8 minutes', 'synthetic');
END $$;
