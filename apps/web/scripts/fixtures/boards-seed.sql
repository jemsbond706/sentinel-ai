-- Synthetic data for the dashboard browser suites. Test databases only: organization "lab-one".
-- Every address is from the documentation ranges (RFC 5737) and nothing here describes a real network.
INSERT INTO assets (org_id,id,name,address,kind,simulated)
SELECT o.id, gen_random_uuid(), v.n, v.a::inet, v.k, true FROM organizations o, (VALUES
('FortiGate-201F','192.0.2.101','firewall'),('core-sw-01','192.0.2.102','switch'),('edge-rtr-01','192.0.2.103','router'),
('srv-db-01','192.0.2.110','server'),('srv-web-01','192.0.2.111','server'),('srv-web-02','192.0.2.112','server'),
('srv-backup','192.0.2.113','server'),('vm-ad-01','192.0.2.120','vm'),('vm-mail-01','192.0.2.121','vm'),('ups-room-1','192.0.2.130','other'),
('branch-samarkand','192.0.2.140','router'),('branch-bukhara','192.0.2.141','router')) v(n,a,k) WHERE o.slug='lab-one';
INSERT INTO monitoring_samples (org_id,asset_id,observed_at,reachable,latency_ms,scheduled)
SELECT a.org_id,a.id, now()-g*interval '10 minutes', x.up, CASE WHEN x.up THEN (4+(hashtext(a.name||g)&15)) END, true
FROM assets a, generate_series(0,143) g, LATERAL (SELECT NOT (a.name IN ('srv-backup','branch-bukhara') AND g<14) AS up) x
WHERE host(a.address) ~ '^192\.0\.2\.1[0-4][0-9]$';
INSERT INTO monitoring_alerts (org_id,id,asset_id,device_name,opened_at) SELECT org_id,gen_random_uuid(),id,name,now()-interval '140 minutes' FROM assets WHERE name IN ('srv-backup','branch-bukhara');
INSERT INTO security_events (org_id,syslog_id,occurred_at,family,vendor,category,state,severity,name,subject,device,src_ip,dst_ip,src_port,dst_port,src_country,action,repeats,message)
SELECT o.id, g, now()-(random()*random()*interval '24 hours'), 'attack', v.vendor, v.cat, null, v.sev, v.name, null, 'FortiGate-201F',
 (v.net||(1+(random()*v.spread)::int))::inet, ('192.0.2.'||(110+(random()*3)::int))::inet, 1024+(random()*60000)::int, v.port, v.country, v.act, 1+(random()*20)::int, v.name||' from lab generator'
FROM organizations o, generate_series(1,6000) g, LATERAL (SELECT * FROM (VALUES
(0,'Fortinet','ips','critical','Apache.Log4j.RCE','203.0.113.',4,443,'Germany','blocked'),
(1,'Fortinet','ips','high','SSH.Brute.Force','203.0.113.',9,22,'Netherlands','blocked'),
(2,'Fortinet','login','high','Admin login failed','198.51.100.',6,443,'China','denied'),
(3,'Palo Alto','scan','medium','TCP port scan','198.51.100.',40,3389,'Brazil','blocked'),
(4,'Palo Alto','scan','low','ICMP sweep','198.51.100.',60,0,'India','allowed'),
(5,'Cisco','web','medium','SQL injection attempt','203.0.113.',30,80,'France','blocked')) t(i,vendor,cat,sev,name,net,spread,port,country,act)
 WHERE i = CASE WHEN g%40=0 THEN 0 ELSE 1+(g%5) END) v WHERE o.slug='lab-one';
INSERT INTO security_events (org_id,syslog_id,occurred_at,family,vendor,category,state,severity,name,subject,device,message)
SELECT o.id, 100000+g, now()-g*interval '17 minutes','system','Fortinet','vpn', CASE WHEN g%2=0 THEN 'recovered' ELSE 'problem' END,'medium','VPN tunnel '||CASE WHEN g%2=0 THEN 'up' ELSE 'down' END,'bukhara-hq','FortiGate-201F','IPsec phase1 state change' FROM organizations o, generate_series(1,40) g WHERE o.slug='lab-one';
INSERT INTO syslog_messages (org_id,received_at,sender,transport,format,facility,severity,hostname,app,message)
SELECT o.id, now()-random()*interval '24 hours','192.0.2.101','udp','rfc5424',16,(random()*7)::int, (ARRAY['FortiGate-201F','core-sw-01','srv-db-01'])[1+g%3],(ARRAY['traffic','kernel','postgres'])[1+g%3],
 (ARRAY['type=traffic action=deny srcip=198.51.100.'||(g%60)||' dstport=3389','%LINK-3-UPDOWN: Interface Gi1/0/'||(g%48)||', changed state to down','ERROR: canceling statement due to statement timeout'])[1+g%3]
FROM organizations o, generate_series(1,9000) g WHERE o.slug='lab-one';
INSERT INTO incidents (org_id,id,title,severity,status,asset_id,created_at) SELECT a.org_id,gen_random_uuid(),v.t,v.s,v.st,a.id,now()-v.age::interval FROM assets a JOIN (VALUES
('Log4j exploitation attempts on web tier','critical','open','srv-web-01','3 hours'),('SSH brute force against edge','high','investigating','edge-rtr-01','9 hours'),
('Backup server unreachable','high','open','srv-backup','2 hours'),('Repeated admin login failures','medium','open','FortiGate-201F','20 hours')) v(t,s,st,n,age) ON v.n=a.name;
INSERT INTO vulnerabilities (org_id,id,fingerprint,title,severity,cvss,cve,asset_id,due_at,first_seen) SELECT a.org_id,gen_random_uuid(),encode(sha256((v.t||a.name)::bytea),'hex'),v.t,v.s,v.c,ARRAY[v.cve],a.id,now()+v.due::interval,now()-interval '12 days' FROM assets a JOIN (VALUES
('OpenSSH signal handler race','high',8.1,'CVE-2024-6387','srv-db-01','5 days'),('Log4j remote code execution','critical',10.0,'CVE-2021-44228','srv-web-01','-2 days'),
('FortiOS SSL VPN out-of-bounds write','critical',9.6,'CVE-2024-21762','FortiGate-201F','1 day'),('TLS 1.0 enabled','medium',5.3,'CVE-2011-3389','vm-mail-01','40 days')) v(t,s,c,cve,n,due) ON v.n=a.name;
ANALYZE;
