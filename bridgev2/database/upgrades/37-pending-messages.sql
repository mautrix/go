-- v37 (compatible with v9+): Persist pending outgoing messages
CREATE TABLE pending_message (
	bridge_id        TEXT    NOT NULL,
	room_id          TEXT    NOT NULL,
	room_receiver    TEXT    NOT NULL,
	txn_id           TEXT    NOT NULL,

	mxid             TEXT    NOT NULL,
	part_id          TEXT    NOT NULL,
	sender_id        TEXT    NOT NULL,
	sender_mxid      TEXT    NOT NULL,
	timestamp        BIGINT  NOT NULL,
	thread_root_id   TEXT,
	reply_to_id      TEXT,
	reply_to_part_id TEXT,
	send_txn_id      TEXT,
	metadata         jsonb   NOT NULL,

	event_type       TEXT    NOT NULL,
	msgtype          TEXT,
	thread_root_mxid TEXT,
	double_puppeted  BOOLEAN NOT NULL,
	client_txn_id    TEXT,
	disappear_type   TEXT,
	disappear_timer  BIGINT,
	acked_at         BIGINT,
	timed_out        BOOLEAN NOT NULL DEFAULT false,

	PRIMARY KEY (bridge_id, room_id, room_receiver, txn_id),
	CONSTRAINT pending_message_room_fkey FOREIGN KEY (bridge_id, room_id, room_receiver)
		REFERENCES portal (bridge_id, id, receiver)
		ON DELETE CASCADE ON UPDATE CASCADE
);
