"""Budget Security: project read/write service tokens.

Allows ``create`` and ``update`` permission rows on a project and adds the view Hasura uses
to decide which service token may write to which project.

The view joins the write grants to ``api_service_token_project_access``, so a write grant
is only live while the same token can read the project: not revoked, not expired, service
principal and creators active, and the creator still able to see the project.
"""

from django.db import migrations, models


CREATE_SERVICE_TOKEN_PROJECT_WRITE_ACCESS_VIEW = """
CREATE VIEW api_service_token_project_write_access AS
SELECT DISTINCT
    api_servicetokenpermission.token_id,
    api_servicetokenpermission.resource_id AS project_id,
    api_servicetokenpermission.action
FROM api_servicetokenpermission
INNER JOIN api_service_token_project_access
    ON api_service_token_project_access.token_id = api_servicetokenpermission.token_id
    AND api_service_token_project_access.project_id = api_servicetokenpermission.resource_id
WHERE
    api_servicetokenpermission.resource_type = 'project'
    AND api_servicetokenpermission.action IN ('create', 'update')
    AND api_servicetokenpermission.resource_id IS NOT NULL
    AND api_servicetokenpermission.constraints = '{}'::jsonb
"""

DROP_SERVICE_TOKEN_PROJECT_WRITE_ACCESS_VIEW = """
DROP VIEW IF EXISTS api_service_token_project_write_access;
"""

# Rows the previous constraint would reject; removed before it is restored.
DELETE_PROJECT_WRITE_PERMISSIONS = """
DELETE FROM api_servicetokenpermission
WHERE resource_type = 'project' AND action IN ('create', 'update');
"""


class Migration(migrations.Migration):
    dependencies = [
        ("api", "0010_service_token_infrastructure_access_views"),
    ]

    operations = [
        migrations.RemoveConstraint(
            model_name="servicetokenpermission",
            name="api_stp_allowed_resource_action",
        ),
        # Reversal runs bottom-up: the rows go after the new constraint is dropped
        # and before the old one comes back.
        migrations.RunSQL(
            sql=migrations.RunSQL.noop,
            reverse_sql=DELETE_PROJECT_WRITE_PERMISSIONS,
        ),
        migrations.AddConstraint(
            model_name="servicetokenpermission",
            constraint=models.CheckConstraint(
                condition=(
                    models.Q(
                        ("action__in", ["read", "create", "update", "delete"]),
                        ("resource_type", "oplog"),
                    )
                    | models.Q(
                        ("action__in", ["read", "create", "update"]),
                        ("resource_type", "project"),
                    )
                    | models.Q(("action", "read"), ("resource_type", "client"))
                ),
                name="api_stp_allowed_resource_action",
            ),
        ),
        migrations.RunSQL(
            sql=CREATE_SERVICE_TOKEN_PROJECT_WRITE_ACCESS_VIEW,
            reverse_sql=DROP_SERVICE_TOKEN_PROJECT_WRITE_ACCESS_VIEW,
        ),
    ]
