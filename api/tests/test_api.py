import os

os.environ["JWT_SECRET"] = "testing-only-secret-with-at-least-32-bytes"
os.environ["AUTO_CREATE_SCHEMA"] = "false"

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from database import Base, get_db
import models  # noqa: F401
from main import app


engine = create_engine(
    "sqlite://",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
Base.metadata.create_all(engine)


def override_get_db():
    with TestingSession() as session:
        yield session


app.dependency_overrides[get_db] = override_get_db


def setup_function():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)


def test_registration_org_scope_and_ip_allocation_history():
    with TestClient(app) as client:
        registered = client.post(
            "/api/v1/auth/register",
            json={
                "name": "Network Engineer",
                "email": "net@example.test",
                "password": "correct horse battery staple",
                "organization_name": "Example Networks",
            },
        )
        assert registered.status_code == 201, registered.text
        token = registered.json()["accessToken"]
        organization_id = registered.json()["organization"]["id"]
        headers = {"Authorization": f"Bearer {token}"}

        site_response = client.post(
            f"/api/v1/organizations/{organization_id}/sites",
            headers=headers,
            json={"name": "HQ", "description": "Main office", "latitude": 1.2, "longitude": 2.3},
        )
        assert site_response.status_code == 201, site_response.text
        site_id = site_response.json()["id"]

        parent = client.post(
            f"/api/v1/organizations/{organization_id}/sites/{site_id}/subnets",
            headers=headers,
            json={"cidr": "10.10.0.0/24", "name": "Office pool"},
        )
        assert parent.status_code == 201, parent.text
        child = client.post(
            f"/api/v1/organizations/{organization_id}/sites/{site_id}/subnets",
            headers=headers,
            json={"cidr": "10.10.0.0/25", "name": "Floor 1"},
        )
        assert child.status_code == 201, child.text
        assert child.json()["parentSubnetId"] == parent.json()["id"]
        split = client.post(
            f"/api/v1/organizations/{organization_id}/sites/{site_id}/subnets/{child.json()['id']}/subdivide?prefix_length=26",
            headers=headers,
        )
        assert split.status_code == 201, split.text
        assert len(split.json()) == 2

        allocated = client.post(
            f"/api/v1/organizations/{organization_id}/subnets/{split.json()[0]['id']}/addresses",
            headers=headers,
            json={"address": "10.10.0.14", "hostname": "printer", "status": "reserved"},
        )
        assert allocated.status_code == 201, allocated.text
        updated = client.patch(
            f"/api/v1/organizations/{organization_id}/addresses/{allocated.json()['id']}",
            headers=headers,
            json={"status": "allocated", "note": "Assigned to printer"},
        )
        assert updated.status_code == 200, updated.text
        history = client.get(
            f"/api/v1/organizations/{organization_id}/addresses/{allocated.json()['id']}/history",
            headers=headers,
        )
        assert [event["newStatus"] for event in history.json()] == ["allocated", "reserved"]

        invitation = client.post(
            f"/api/v1/organizations/{organization_id}/invitations",
            headers=headers,
            json={"email": "auditor@example.test", "role": "read_only_auditor"},
        )
        assert invitation.status_code == 201, invitation.text
        assert "token_hash" not in invitation.text
        auditor = client.post(
            "/api/v1/auth/register",
            json={
                "name": "Read Only Auditor",
                "email": "auditor@example.test",
                "password": "another correct horse battery staple",
                "organization_name": "Auditor Personal Workspace",
            },
        )
        accepted = client.post(
            "/api/v1/invitations/accept",
            headers={"Authorization": f"Bearer {auditor.json()['accessToken']}"},
            json={"token": invitation.json()["invitationToken"]},
        )
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["role"] == "read_only_auditor"

        team = client.post(
            f"/api/v1/organizations/{organization_id}/teams",
            headers=headers,
            json={"name": "Operations", "description": "Network operations"},
        )
        assert team.status_code == 201, team.text
        added = client.post(
            f"/api/v1/organizations/{organization_id}/teams/{team.json()['id']}/members",
            headers=headers,
            json={"user_id": auditor.json()["user"]["id"]},
        )
        assert added.status_code == 201, added.text
        audit_log = client.get(
            f"/api/v1/organizations/{organization_id}/audit-events",
            headers={"Authorization": f"Bearer {auditor.json()['accessToken']}"},
        )
        assert audit_log.status_code == 200
        assert any(row["action"] == "invitation.accepted" for row in audit_log.json())

        vlan = client.post(
            f"/api/v1/organizations/{organization_id}/sites/{site_id}/vlans",
            headers=headers,
            json={"number": 24, "name": "Office", "status": "active"},
        )
        assert vlan.status_code == 201, vlan.text
        first_device = client.post(
            f"/api/v1/organizations/{organization_id}/sites/{site_id}/devices",
            headers=headers,
            json={"name": "Core switch", "category": "switch", "management_ip": "192.0.2.1", "rack_information": "Rack A / U12"},
        )
        second_device = client.post(
            f"/api/v1/organizations/{organization_id}/sites/{site_id}/devices",
            headers=headers,
            json={"name": "Edge router", "category": "router", "management_ip": "192.0.2.2"},
        )
        assert first_device.status_code == second_device.status_code == 201
        first_interface = client.post(
            f"/api/v1/organizations/{organization_id}/devices/{first_device.json()['id']}/interfaces",
            headers=headers,
            json={"name": "Gi0/1", "vlan_id": vlan.json()["id"], "speed_mbps": 1000, "duplex": "full"},
        )
        second_interface = client.post(
            f"/api/v1/organizations/{organization_id}/devices/{second_device.json()['id']}/interfaces",
            headers=headers,
            json={"name": "Gi0/0", "vlan_id": vlan.json()["id"]},
        )
        assert first_interface.status_code == second_interface.status_code == 201
        link = client.post(
            f"/api/v1/organizations/{organization_id}/sites/{site_id}/topology/links",
            headers=headers,
            json={"source_interface_id": first_interface.json()["id"], "target_interface_id": second_interface.json()["id"]},
        )
        assert link.status_code == 201, link.text
        exported = client.get(
            f"/api/v1/organizations/{organization_id}/sites/{site_id}/topology/export",
            headers=headers,
        )
        assert len(exported.json()["nodes"]) == 2
        assert len(exported.json()["links"]) == 1


def test_network_routes_require_authentication():
    with TestClient(app) as client:
        result = client.get("/api/v1/organizations/nope/sites")
        assert result.status_code == 401
