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
-- Published 3D models. One stable identity per successful upload.
CREATE TABLE IF NOT EXISTS public.viewer_versions(
 file_id integer NOT NULL REFERENCES public.revit_files(id) ON DELETE CASCADE,
 version integer NOT NULL CHECK(version>0), published_at timestamp, publisher text,
 ifc_key text NOT NULL, frag_key text NOT NULL, mapped integer NOT NULL,
 PRIMARY KEY(file_id,version), UNIQUE(file_id,ifc_key), UNIQUE(file_id,frag_key)
);
CREATE TABLE IF NOT EXISTS public.viewer_elements(
 file_id integer NOT NULL, version integer NOT NULL,
 element_id bigint, ifc_guid text, element_name text,
 FOREIGN KEY(file_id,version) REFERENCES public.viewer_versions(file_id,version) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS viewer_guid ON public.viewer_elements(file_id,version,ifc_guid);
CREATE INDEX IF NOT EXISTS viewer_element ON public.viewer_elements(file_id,version,element_id);
WITH seeded AS (
 INSERT INTO viewer_versions(file_id,version,published_at,ifc_key,frag_key,mapped)
 SELECT f.id,1,f.ifc_uploaded_at,f.ifc_r2_key,f.frag_r2_key,
 (SELECT count(*) FROM element_mapping m WHERE m.file_id=f.id)
 FROM revit_files f WHERE f.frag_status='ready' AND f.ifc_r2_key IS NOT NULL AND f.frag_r2_key IS NOT NULL
 AND NOT EXISTS(SELECT 1 FROM viewer_versions v WHERE v.file_id=f.id)
 ON CONFLICT DO NOTHING RETURNING file_id,version
)
INSERT INTO viewer_elements SELECT s.file_id,s.version,m.element_id,m.ifc_guid,m.element_name
FROM seeded s JOIN element_mapping m ON m.file_id=s.file_id;

CREATE TABLE IF NOT EXISTS bimchat_archive.transmittals(
 project_id integer NOT NULL REFERENCES public.projects(id) ON DELETE CASCADE,
 number text NOT NULL, data jsonb NOT NULL, PRIMARY KEY(project_id,number)
);
CREATE TABLE IF NOT EXISTS bimchat_archive.work_time(
 email text NOT NULL, tick bigint NOT NULL, project_id integer NOT NULL REFERENCES public.projects(id) ON DELETE CASCADE,
 model integer, activity text NOT NULL CHECK(activity IN ('Revit','External','Consultation','Processing')),
 entry uuid NOT NULL, PRIMARY KEY(email,tick)
);
CREATE INDEX IF NOT EXISTS work_time_project_tick ON bimchat_archive.work_time(project_id,tick);

CREATE TABLE IF NOT EXISTS bimchat_archive.warning_scans (
 project_id integer NOT NULL REFERENCES public.projects(id) ON DELETE CASCADE,
 model integer NOT NULL REFERENCES public.revit_files(id) ON DELETE CASCADE,
 revision integer NOT NULL, data jsonb NOT NULL, PRIMARY KEY(project_id,model,revision)
);

CREATE TABLE IF NOT EXISTS bimchat_archive.project_controls (
 project_id integer PRIMARY KEY REFERENCES projects(id) ON DELETE CASCADE,
 revision integer NOT NULL, config jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS bimchat_archive.quantity_versions (
 project_id integer NOT NULL REFERENCES public.projects(id) ON DELETE CASCADE,
 model integer NOT NULL REFERENCES public.revit_files(id) ON DELETE CASCADE,
 revision integer NOT NULL, data jsonb NOT NULL, PRIMARY KEY(project_id,model,revision)
);
CREATE TABLE IF NOT EXISTS bimchat_archive.estimate_versions (
 project_id integer NOT NULL REFERENCES public.projects(id) ON DELETE CASCADE,
 estimate uuid NOT NULL, revision integer NOT NULL, data jsonb NOT NULL,
 PRIMARY KEY(project_id,estimate,revision)
);
CREATE TABLE IF NOT EXISTS bimchat_archive.report_templates (
 scope text NOT NULL, name text NOT NULL, settings jsonb NOT NULL,
 PRIMARY KEY(scope,name)
);

CREATE TABLE IF NOT EXISTS bimchat_archive.clash_issues(
 project_id integer NOT NULL REFERENCES public.projects(id) ON DELETE CASCADE,
 issue_key text NOT NULL, data jsonb NOT NULL, updated_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(project_id,issue_key)
);

CREATE TABLE IF NOT EXISTS bimchat_archive.drive_library (
 project_id integer PRIMARY KEY REFERENCES public.projects(id) ON DELETE CASCADE,
 data jsonb NOT NULL
);
-- TEST52. Company membership never creates a project grant or changes org_owners.
CREATE TABLE IF NOT EXISTS bimchat_archive.companies (
 id uuid PRIMARY KEY, name text NOT NULL, owner_email text NOT NULL,
 revision integer NOT NULL DEFAULT 1, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS bimchat_archive.company_people (
 company uuid NOT NULL REFERENCES bimchat_archive.companies(id) ON DELETE CASCADE,
 email text NOT NULL, role text NOT NULL CHECK(role IN ('Manager','Member','Guest')),
 accepted boolean NOT NULL DEFAULT false, expires timestamptz NOT NULL,
 PRIMARY KEY(company,email)
);
CREATE TABLE IF NOT EXISTS bimchat_archive.company_projects (
 project_id integer PRIMARY KEY REFERENCES public.projects(id) ON DELETE CASCADE,
 company uuid NOT NULL REFERENCES bimchat_archive.companies(id) ON DELETE CASCADE
);