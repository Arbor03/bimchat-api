CREATE TABLE IF NOT EXISTS bimchat_archive.documents (
 project_id integer NOT NULL REFERENCES public.projects(id) ON DELETE CASCADE,
 id uuid NOT NULL,
 code text NOT NULL,
 data jsonb NOT NULL,
 PRIMARY KEY(project_id,id),
 UNIQUE(project_id,code)
);
CREATE TABLE IF NOT EXISTS bimchat_archive.team_policies (
 project_id integer PRIMARY KEY REFERENCES public.projects(id) ON DELETE CASCADE,
 data jsonb NOT NULL
);
-- Membership removal must clear stale team seats and individual access before reinvitation.
CREATE OR REPLACE FUNCTION bimchat_archive.clear_team_seats() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 UPDATE bimchat_archive.team_policies SET data=jsonb_set(jsonb_set(jsonb_set(data,'{teams}',
 COALESCE((SELECT jsonb_agg(jsonb_set(t,'{people}',COALESCE(
 (SELECT jsonb_agg(x) FROM jsonb_array_elements(t->'people') x WHERE lower(x->>'email')<>lower(OLD.user_email)),'[]')))
 FROM jsonb_array_elements(data->'teams') t),'[]')),'{grants}',
 COALESCE((SELECT jsonb_agg(g) FROM jsonb_array_elements(data->'grants') g WHERE COALESCE(lower(g->>'email'),'')<>lower(OLD.user_email)),'[]')),
 '{roles}',(data->'roles')-lower(OLD.user_email)) WHERE project_id=OLD.project_id;
 UPDATE bimchat_archive.team_policies SET data=jsonb_set(data,'{admins}',COALESCE(data->'admins','[]')-lower(OLD.user_email)) WHERE project_id=OLD.project_id;
 RETURN OLD;
END $$;
DROP TRIGGER IF EXISTS team_seat_cleanup ON public.project_members;
CREATE TRIGGER team_seat_cleanup AFTER DELETE ON public.project_members
FOR EACH ROW EXECUTE FUNCTION bimchat_archive.clear_team_seats();

CREATE TABLE IF NOT EXISTS bimchat_archive.project_org(project_id integer PRIMARY KEY REFERENCES public.projects(id) ON DELETE CASCADE, org_id uuid NOT NULL);
CREATE TABLE IF NOT EXISTS bimchat_archive.org_owners(org_id uuid NOT NULL,email text NOT NULL, PRIMARY KEY(org_id,email));CREATE TABLE IF NOT EXISTS bimchat_archive.notification_reads(email text NOT NULL, notification_id text NOT NULL, PRIMARY KEY(email,notification_id));
