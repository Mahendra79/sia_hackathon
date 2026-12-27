-- APEX QUANTUM 2027: created by `npm run check:setup -- --create`.
-- Safe to run again: it does not delete existing data.

-- Own schema, so this website's tables stay separate from everything else in the database.
create schema if not exists apex;

create table if not exists apex.apex_registrations (
  id                   text primary key,               -- AQ-01, AQ-02, ...
  team_name            text not null,
  leader_name          text not null,
  leader_email         text not null,
  leader_phone         text not null,
  organization         text not null,
  team_size            integer not null check (team_size between 3 and 5),
  members              jsonb not null default '[]',
  track                text not null default 'Undecided',
  fee_total            integer not null check (fee_total >= 0),   -- rupees
  payment_status       text not null default 'Pending'
                       check (payment_status in ('Pending', 'Confirmed', 'Flagged')),
  razorpay_order_id    text unique,
  razorpay_payment_id  text unique,
  payment_method       text,                           -- upi, card, netbanking, ...
  amount_paid          integer,                        -- rupees
  paid_at              timestamptz,
  finalist             boolean not null default false,
  score                integer not null default 0,
  repo                 text not null default 'Pending submission',
  source               text not null default 'public_form',
  created_at           timestamptz not null default now()
);

-- One row: fee, registration open/closed, problems, schedule, prizes, rules, activity log.
create table if not exists apex.apex_event_settings (
  id    integer primary key check (id = 1),
  data  jsonb not null default '{}'
);

-- Only the website's server (direct database connection) may read or write. Public API keys get nothing.
alter table apex.apex_registrations  enable row level security;
alter table apex.apex_event_settings enable row level security;
revoke all on apex.apex_registrations, apex.apex_event_settings from anon, authenticated;
