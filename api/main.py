from __future__ import annotations
import hashlib, ipaddress, platform, re, secrets, shutil, socket, subprocess, time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from uuid import uuid4
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select, and_, func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from database import Base, engine, get_db, settings
from models import AuditEvent, Device, DeviceAlert, Interface, IPAddress, IPAddressEvent, Membership, NetworkCheck, Organization, OrganizationInvitation, ServiceDocument, Site, Subnet, Team, TeamMembership, TopologyLink, User, VLAN, VLANEvent
from security import current_user, hash_password, issue_token, verify_password
from ipam import subnet_details

if len(settings.jwt_secret) < 32:
    raise RuntimeError("JWT_SECRET must contain at least 32 characters.")
@asynccontextmanager
async def lifespan(_:FastAPI):
    if settings.auto_create_schema:
        Base.metadata.create_all(engine)
    yield

app=FastAPI(title="NetScope API",version="0.2.0-alpha",description="Organization-scoped network inventory, IPAM, VLAN, topology, monitoring, and DHCP/DNS documentation API.",lifespan=lifespan)
app.add_middleware(CORSMiddleware,allow_origins=[settings.cors_origin],allow_credentials=True,allow_methods=["GET","POST","PATCH","DELETE"],allow_headers=["Authorization","Content-Type"])

def slugify(value:str)->str:
    value=re.sub(r"[^a-z0-9]+","-",value.strip().lower()).strip("-")
    return value[:150] or "organization"

def network(value:str)->ipaddress.IPv4Network|ipaddress.IPv6Network:
    try:return ipaddress.ip_network(value,strict=False)
    except ValueError as exc:raise HTTPException(422,"Enter a valid IPv4 or IPv6 CIDR.") from exc

def ip_value(value:str)->ipaddress.IPv4Address|ipaddress.IPv6Address:
    try:return ipaddress.ip_address(value)
    except ValueError as exc:raise HTTPException(422,"Enter a valid IPv4 or IPv6 address.") from exc

def member(db:Session,user:User,organization_id:str,roles:tuple[str,...]=("owner","administrator","network_administrator","network_engineer","technician","read_only_auditor","viewer"))->Membership:
    item=db.scalar(select(Membership).where(Membership.user_id==user.id,Membership.organization_id==organization_id))
    if not item:raise HTTPException(404,"Organization not found.")
    if item.role not in roles:raise HTTPException(403,"Your organization role cannot perform this action.")
    return item

def site_for_org(db:Session,site_id:str,organization_id:str)->Site:
    site=db.scalar(select(Site).where(Site.id==site_id,Site.organization_id==organization_id))
    if not site:raise HTTPException(404,"Site not found in this organization.")
    return site

class RegisterIn(BaseModel):
    name:str=Field(min_length=2,max_length=120);email:str=Field(min_length=5,max_length=255);password:str=Field(min_length=12,max_length=128);organization_name:str=Field(min_length=2,max_length=140)
class LoginIn(BaseModel): email:str;password:str
class OrgIn(BaseModel): name:str=Field(min_length=2,max_length=140)
class SiteIn(BaseModel): name:str=Field(min_length=2,max_length=120);description:str="";address:str|None=None;latitude:float|None=None;longitude:float|None=None;timezone:str="UTC";contact_information:str="";notes:str=""
class SubnetIn(BaseModel): cidr:str;name:str=Field(min_length=1,max_length=120);gateway:str|None=None;vlan_id:str|None=None;description:str=""
class AddressIn(BaseModel): address:str;hostname:str="";status:str="reserved";device_id:str|None=None;description:str=""
class VLANIn(BaseModel): number:int=Field(ge=1,le=4094);name:str;status:str="active";purpose:str="general";description:str=""
class VLANStatusIn(BaseModel): status:str;note:str=""
class DeviceIn(BaseModel): name:str;hostname:str="";category:str="switch";vendor:str="";model:str="";serial_number:str="";mac_address:str|None=None;management_ip:str|None=None;location:str="";rack_information:str="";firmware_version:str="";purchase_information:str="";topology_group:str="default";notes:str=""
class DeviceUpdateIn(BaseModel): name:str|None=None;hostname:str|None=None;category:str|None=None;vendor:str|None=None;model:str|None=None;serial_number:str|None=None;mac_address:str|None=None;management_ip:str|None=None;location:str|None=None;rack_information:str|None=None;firmware_version:str|None=None;purchase_information:str|None=None;topology_group:str|None=None;status:str|None=None;notes:str|None=None
class InterfaceIn(BaseModel): name:str;interface_type:str="ethernet";mac_address:str|None=None;ip_address:str|None=None;vlan_id:str|None=None;speed_mbps:int|None=Field(default=None,ge=1);duplex:str="unknown";admin_state:str="up";description:str=""
class AddressUpdateIn(BaseModel): status:str;device_id:str|None=None;hostname:str|None=None;description:str|None=None;note:str=""
class LinkUpdateIn(BaseModel): source_interface_id:str;target_interface_id:str;link_type:str="ethernet";description:str=""
class InvitationIn(BaseModel): email:str;role:str="read_only_auditor"
class AcceptInvitationIn(BaseModel): token:str=Field(min_length=30,max_length=200)
class RoleUpdateIn(BaseModel): role:str
class TeamIn(BaseModel): name:str=Field(min_length=2,max_length=100);description:str=""
class TeamMemberIn(BaseModel): user_id:str

VALID_ROLES={"owner","administrator","network_administrator","network_engineer","technician","read_only_auditor","viewer"}

def utc_datetime(value:datetime)->datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)

def audit(db:Session,organization_id:str,user:User|None,action:str,resource_type:str,resource_id:str|None=None,details:dict|None=None):
    db.add(AuditEvent(organization_id=organization_id,actor_user_id=user.id if user else None,action=action,resource_type=resource_type,resource_id=resource_id,details=details or {}))
class LinkIn(BaseModel): source_interface_id:str;target_interface_id:str;link_type:str="ethernet";description:str=""
class ServiceIn(BaseModel): kind:str;name:str;server_address:str|None=None;domain_or_scope:str="";records:dict={};notes:str="";operational_state:str="documentation_only"

@app.get("/health")
def health():return {"status":"ok"}

@app.post("/api/v1/auth/register",status_code=201)
def register(data:RegisterIn,db:Session=Depends(get_db)):
    email=data.email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email):raise HTTPException(422,"Enter a valid email address.")
    if db.scalar(select(User).where(User.email==email)):raise HTTPException(409,"An account with this email already exists.")
    name=data.organization_name.strip();slug=slugify(name);suffix=2
    while db.scalar(select(Organization).where(Organization.slug==slug)):
        slug=f"{slugify(name)[:140]}-{suffix}";suffix+=1
    user=User(name=data.name.strip(),email=email,password_hash=hash_password(data.password));org=Organization(name=name,slug=slug);db.add_all([user,org]);db.flush();db.add(Membership(user_id=user.id,organization_id=org.id,role="owner"));db.commit()
    return {"accessToken":issue_token(user),"user":{"id":user.id,"name":user.name,"email":user.email},"organization":{"id":org.id,"name":org.name,"slug":org.slug}}

@app.post("/api/v1/auth/login")
def login(data:LoginIn,db:Session=Depends(get_db)):
    user=db.scalar(select(User).where(User.email==data.email.strip().lower()))
    if not user or not verify_password(data.password,user.password_hash):raise HTTPException(401,"Invalid email or password.")
    return {"accessToken":issue_token(user),"user":{"id":user.id,"name":user.name,"email":user.email}}

@app.get("/api/v1/organizations")
def organizations(user:User=Depends(current_user),db:Session=Depends(get_db)):
    rows=db.scalars(select(Organization).join(Membership).where(Membership.user_id==user.id).order_by(Organization.name)).all()
    return [{"id":x.id,"name":x.name,"slug":x.slug,"role":member(db,user,x.id).role} for x in rows]

@app.post("/api/v1/organizations",status_code=201)
def create_organization(data:OrgIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    slug=slugify(data.name);org=Organization(name=data.name.strip(),slug=slug);db.add(org);db.flush();db.add(Membership(organization_id=org.id,user_id=user.id,role="owner"));db.commit();return {"id":org.id,"name":org.name,"slug":org.slug}

@app.get("/api/v1/organizations/{organization_id}/members")
def list_members(organization_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);rows=db.execute(select(Membership,User).join(User,User.id==Membership.user_id).where(Membership.organization_id==organization_id).order_by(User.name)).all()
    return [{"id":m.id,"userId":u.id,"name":u.name,"email":u.email,"role":m.role} for m,u in rows]

@app.patch("/api/v1/organizations/{organization_id}/members/{user_id}")
def update_member_role(organization_id:str,user_id:str,data:RoleUpdateIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner",));role=data.role.strip().lower()
    if role not in VALID_ROLES:raise HTTPException(422,"Unknown organization role.")
    target=db.scalar(select(Membership).where(Membership.organization_id==organization_id,Membership.user_id==user_id))
    if not target:raise HTTPException(404,"Organization member not found.")
    if target.role=="owner" and role!="owner" and db.scalar(select(func.count(Membership.id)).where(Membership.organization_id==organization_id,Membership.role=="owner"))<=1:raise HTTPException(409,"An organization must keep at least one owner.")
    old=target.role;target.role=role;audit(db,organization_id,user,"member.role_changed","membership",target.id,{"previousRole":old,"role":role});db.commit();return {"userId":user_id,"role":role}

@app.post("/api/v1/organizations/{organization_id}/invitations",status_code=201)
def create_invitation(organization_id:str,data:InvitationIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator"));email=data.email.strip().lower();role=data.role.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email):raise HTTPException(422,"Enter a valid email address.")
    if role not in VALID_ROLES or role=="owner":raise HTTPException(422,"Choose a supported non-owner role.")
    existing_user=db.scalar(select(User).where(User.email==email))
    if existing_user and db.scalar(select(Membership).where(Membership.organization_id==organization_id,Membership.user_id==existing_user.id)):raise HTTPException(409,"This user is already an organization member.")
    raw=secrets.token_urlsafe(36);item=OrganizationInvitation(organization_id=organization_id,email=email,role=role,token_hash=hashlib.sha256(raw.encode()).hexdigest(),expires_at=datetime.now(timezone.utc)+timedelta(days=7),invited_by=user.id)
    db.add(item);audit(db,organization_id,user,"invitation.created","invitation",item.id,{"email":email,"role":role});db.commit()
    return {"id":item.id,"email":email,"role":role,"expiresAt":item.expires_at,"invitationToken":raw,"delivery":"No email provider is configured. Share this one-time token through your approved channel."}

@app.get("/api/v1/organizations/{organization_id}/invitations")
def list_invitations(organization_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator"));rows=db.scalars(select(OrganizationInvitation).where(OrganizationInvitation.organization_id==organization_id).order_by(OrganizationInvitation.created_at.desc())).all()
    return [{"id":x.id,"email":x.email,"role":x.role,"createdAt":x.created_at,"expiresAt":x.expires_at,"acceptedAt":x.accepted_at,"status":"accepted" if x.accepted_at else "expired" if utc_datetime(x.expires_at)<datetime.now(timezone.utc) else "pending"} for x in rows]

@app.post("/api/v1/invitations/accept")
def accept_invitation(data:AcceptInvitationIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    digest=hashlib.sha256(data.token.encode()).hexdigest();item=db.scalar(select(OrganizationInvitation).where(OrganizationInvitation.token_hash==digest))
    if not item or item.accepted_at or utc_datetime(item.expires_at)<datetime.now(timezone.utc):raise HTTPException(404,"Invitation is invalid, expired, or already used.")
    if item.email!=user.email:raise HTTPException(403,"Sign in with the invited email address to accept this invitation.")
    if db.scalar(select(Membership).where(Membership.organization_id==item.organization_id,Membership.user_id==user.id)):raise HTTPException(409,"You are already a member of this organization.")
    db.add(Membership(organization_id=item.organization_id,user_id=user.id,role=item.role));item.accepted_at=datetime.now(timezone.utc);audit(db,item.organization_id,user,"invitation.accepted","invitation",item.id);db.commit();return {"organizationId":item.organization_id,"role":item.role}

@app.get("/api/v1/organizations/{organization_id}/audit-events")
def audit_history(organization_id:str,limit:int=Query(100,ge=1,le=500),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","read_only_auditor"));rows=db.scalars(select(AuditEvent).where(AuditEvent.organization_id==organization_id).order_by(AuditEvent.occurred_at.desc()).limit(limit)).all()
    return [{"id":x.id,"actorUserId":x.actor_user_id,"action":x.action,"resourceType":x.resource_type,"resourceId":x.resource_id,"details":x.details,"occurredAt":x.occurred_at} for x in rows]

@app.get("/api/v1/organizations/{organization_id}/teams")
def list_teams(organization_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);rows=db.scalars(select(Team).where(Team.organization_id==organization_id).order_by(Team.name)).all()
    return [{"id":x.id,"name":x.name,"description":x.description,"memberCount":db.scalar(select(func.count(TeamMembership.id)).where(TeamMembership.team_id==x.id)) or 0} for x in rows]

@app.post("/api/v1/organizations/{organization_id}/teams",status_code=201)
def create_team(organization_id:str,data:TeamIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator"));item=Team(organization_id=organization_id,name=data.name.strip(),description=data.description);db.add(item);db.flush();audit(db,organization_id,user,"team.created","team",item.id);db.commit();return {"id":item.id,"name":item.name,"description":item.description}

@app.post("/api/v1/organizations/{organization_id}/teams/{team_id}/members",status_code=201)
def add_team_member(organization_id:str,team_id:str,data:TeamMemberIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator"));team=db.scalar(select(Team).where(Team.id==team_id,Team.organization_id==organization_id));membership=db.scalar(select(Membership).where(Membership.organization_id==organization_id,Membership.user_id==data.user_id))
    if not team or not membership:raise HTTPException(404,"Team or organization member not found.")
    item=TeamMembership(team_id=team.id,user_id=data.user_id);db.add(item);audit(db,organization_id,user,"team.member_added","team",team.id,{"userId":data.user_id})
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"This user is already in the team.") from exc
    return {"teamId":team.id,"userId":data.user_id}

@app.get("/api/v1/organizations/{organization_id}/sites")
def list_sites(organization_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);return [{"id":x.id,"name":x.name,"description":x.description,"address":x.address,"latitude":x.latitude,"longitude":x.longitude,"timezone":x.timezone,"contactInformation":x.contact_information,"notes":x.notes} for x in db.scalars(select(Site).where(Site.organization_id==organization_id).order_by(Site.name)).all()]

@app.post("/api/v1/organizations/{organization_id}/sites",status_code=201)
def create_site(organization_id:str,data:SiteIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));item=Site(organization_id=organization_id,name=data.name.strip(),description=data.description,address=data.address,latitude=data.latitude,longitude=data.longitude,timezone=data.timezone,contact_information=data.contact_information,notes=data.notes);db.add(item);db.commit();return {"id":item.id,"name":item.name,"address":item.address,"timezone":item.timezone}

@app.get("/api/v1/organizations/{organization_id}/subnets/calculate")
def calculate_subnet(organization_id:str,cidr:str=Query(min_length=3,max_length=64),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);return subnet_details(cidr)

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/subnets")
def list_subnets(organization_id:str,site_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);items=db.scalars(select(Subnet).where(Subnet.site_id==site_id).order_by(Subnet.cidr)).all();result=[]
    for x in items:
        details=subnet_details(x.cidr);used=db.scalar(select(func.count(IPAddress.id)).where(IPAddress.subnet_id==x.id,IPAddress.status.in_(["allocated","reserved","dhcp","assigned"]))) or 0;children=db.scalars(select(Subnet.id).where(Subnet.parent_subnet_id==x.id)).all()
        result.append({"id":x.id,"siteId":x.site_id,"cidr":x.cidr,"name":x.name,"gateway":x.gateway,"vlanId":x.vlan_id,"parentSubnetId":x.parent_subnet_id,"childSubnetIds":children,"utilizedAddresses":used,"freeAddressEstimate":max(0,details["usableHosts"]-used),"utilizationPercent":round(used*100/details["usableHosts"],2) if details["usableHosts"] else 0,"description":x.description,**details})
    return result

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/subnets",status_code=201)
def create_subnet(organization_id:str,site_id:str,data:SubnetIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));site_for_org(db,site_id,organization_id);net=network(data.cidr)
    existing=db.scalars(select(Subnet).where(Subnet.site_id==site_id)).all()
    parents=[x for x in existing if network(x.cidr).version==net.version and net.subnet_of(network(x.cidr))]
    if any(network(x.cidr).version==net.version and network(x.cidr).overlaps(net) and not (net.subnet_of(network(x.cidr)) or network(x.cidr).subnet_of(net)) for x in existing):raise HTTPException(409,"This subnet partially overlaps an existing subnet at the site.")
    if data.gateway:
        gateway=ip_value(data.gateway)
        if gateway not in net:raise HTTPException(422,"The gateway must be inside this subnet.")
    parent=min(parents,key=lambda x:network(x.cidr).num_addresses) if parents else None
    item=Subnet(site_id=site_id,cidr=net.with_prefixlen,parent_subnet_id=parent.id if parent else None,name=data.name.strip(),gateway=data.gateway,vlan_id=data.vlan_id,description=data.description);db.add(item)
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"Subnet already exists.") from exc
    return {"id":item.id,"siteId":item.site_id,"cidr":item.cidr,"name":item.name,"gateway":item.gateway,"parentSubnetId":item.parent_subnet_id,**subnet_details(item.cidr)}

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/subnets/{subnet_id}/subdivide",status_code=201)
def subdivide_subnet(organization_id:str,site_id:str,subnet_id:str,prefix_length:int=Query(ge=0,le=128),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));site_for_org(db,site_id,organization_id);parent=db.scalar(select(Subnet).where(Subnet.id==subnet_id,Subnet.site_id==site_id))
    if not parent:raise HTTPException(404,"Parent subnet not found.")
    net=network(parent.cidr)
    if prefix_length<=net.prefixlen or prefix_length>net.max_prefixlen:raise HTTPException(422,"The child prefix must be longer than its parent prefix.")
    count=1 << (prefix_length-net.prefixlen)
    if count>256:raise HTTPException(422,"Subdivision would create more than 256 networks; choose a longer child prefix.")
    addresses=db.scalars(select(IPAddress).join(Subnet).where(Subnet.site_id==site_id)).all()
    if any(ip_value(item.address) in net for item in addresses):raise HTTPException(409,"Release or move all addresses in this subnet before subdividing it.")
    children=list(net.subnets(new_prefix=prefix_length));existing={x.cidr for x in db.scalars(select(Subnet).where(Subnet.site_id==site_id)).all()}
    if any(child.with_prefixlen in existing for child in children):raise HTTPException(409,"One or more child networks already exist.")
    created=[Subnet(site_id=site_id,parent_subnet_id=parent.id,cidr=child.with_prefixlen,name=f"{parent.name} · {index+1}",vlan_id=parent.vlan_id,description=f"Subdivision of {parent.cidr}") for index,child in enumerate(children)]
    db.add_all(created);db.commit()
    return [{"id":item.id,"cidr":item.cidr,"name":item.name,"parentSubnetId":parent.id,**subnet_details(item.cidr)} for item in created]

@app.get("/api/v1/organizations/{organization_id}/subnets/{subnet_id}/addresses")
def list_addresses(organization_id:str,subnet_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);subnet=db.scalar(select(Subnet).join(Site).where(Subnet.id==subnet_id,Site.organization_id==organization_id))
    if not subnet:raise HTTPException(404,"Subnet not found.")
    return [{"id":x.id,"subnetId":x.subnet_id,"address":x.address,"hostname":x.hostname,"status":x.status,"deviceId":x.device_id,"description":x.description} for x in db.scalars(select(IPAddress).where(IPAddress.subnet_id==subnet_id).order_by(IPAddress.address)).all()]

@app.post("/api/v1/organizations/{organization_id}/subnets/{subnet_id}/addresses",status_code=201)
def reserve_address(organization_id:str,subnet_id:str,data:AddressIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));subnet=db.scalar(select(Subnet).join(Site).where(Subnet.id==subnet_id,Site.organization_id==organization_id))
    if not subnet:raise HTTPException(404,"Subnet not found.")
    address=ip_value(data.address);net=network(subnet.cidr)
    if address not in net:raise HTTPException(422,"IP address is outside this subnet.")
    if db.scalar(select(Subnet.id).where(Subnet.parent_subnet_id==subnet.id)):raise HTTPException(409,"Allocate addresses inside the child subnet records after a subnet is subdivided.")
    if data.status not in {"available","allocated","reserved","dhcp","disabled"}:raise HTTPException(422,"Status must be available, allocated, reserved, dhcp, or disabled.")
    if data.device_id and not db.scalar(select(Device).join(Site).where(Device.id==data.device_id,Site.organization_id==organization_id)):raise HTTPException(404,"Device not found in this organization.")
    canonical=str(address);duplicate=db.scalar(select(IPAddress).join(Subnet).where(Subnet.site_id==subnet.site_id,IPAddress.address==canonical))
    if duplicate:raise HTTPException(409,"This IP address is already recorded elsewhere in the overlapping site address space.")
    item=IPAddress(subnet_id=subnet_id,site_id=subnet.site_id,address=canonical,hostname=data.hostname.strip(),status=data.status,device_id=data.device_id,description=data.description);db.add(item)
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"This IP address is already recorded in the subnet.") from exc
    db.add(IPAddressEvent(ip_address_id=item.id,previous_status=None,new_status=item.status,new_device_id=item.device_id,changed_by=user.id,note="Initial address record"));db.commit()
    return {"id":item.id,"subnetId":item.subnet_id,"address":item.address,"hostname":item.hostname,"status":item.status,"deviceId":item.device_id}

@app.get("/api/v1/organizations/{organization_id}/addresses/search")
def search_addresses(organization_id:str,q:str=Query(min_length=1,max_length=253),limit:int=Query(50,ge=1,le=200),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);term=q.strip();rows=db.scalars(select(IPAddress).join(Subnet).join(Site).where(Site.organization_id==organization_id,and_(IPAddress.address.ilike(f"%{term}%")|IPAddress.hostname.ilike(f"%{term}%"))).order_by(IPAddress.address).limit(limit)).all()
    return [{"id":x.id,"address":x.address,"hostname":x.hostname,"status":x.status,"subnetId":x.subnet_id,"deviceId":x.device_id,"siteId":db.get(Subnet,x.subnet_id).site_id} for x in rows]

@app.patch("/api/v1/organizations/{organization_id}/addresses/{address_id}")
def update_address(organization_id:str,address_id:str,data:AddressUpdateIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));item=db.scalar(select(IPAddress).join(Subnet).join(Site).where(IPAddress.id==address_id,Site.organization_id==organization_id))
    if not item:raise HTTPException(404,"IP address not found.")
    if data.status not in {"available","allocated","reserved","dhcp","disabled"}:raise HTTPException(422,"Status must be available, allocated, reserved, dhcp, or disabled.")
    if data.device_id and not db.scalar(select(Device).join(Site).where(Device.id==data.device_id,Site.organization_id==organization_id)):raise HTTPException(404,"Device not found in this organization.")
    old_status,old_device=item.status,item.device_id
    item.status=data.status;item.device_id=data.device_id
    if data.hostname is not None:item.hostname=data.hostname.strip()
    if data.description is not None:item.description=data.description
    db.add(IPAddressEvent(ip_address_id=item.id,previous_status=old_status,new_status=item.status,previous_device_id=old_device,new_device_id=item.device_id,changed_by=user.id,note=data.note[:300]));db.commit()
    return {"id":item.id,"address":item.address,"hostname":item.hostname,"status":item.status,"deviceId":item.device_id}

@app.get("/api/v1/organizations/{organization_id}/addresses/{address_id}/history")
def address_history(organization_id:str,address_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);item=db.scalar(select(IPAddress).join(Subnet).join(Site).where(IPAddress.id==address_id,Site.organization_id==organization_id))
    if not item:raise HTTPException(404,"IP address not found.")
    rows=db.scalars(select(IPAddressEvent).where(IPAddressEvent.ip_address_id==address_id).order_by(IPAddressEvent.changed_at.desc())).all()
    return [{"id":e.id,"previousStatus":e.previous_status,"newStatus":e.new_status,"previousDeviceId":e.previous_device_id,"newDeviceId":e.new_device_id,"changedBy":e.changed_by,"changedAt":e.changed_at,"note":e.note} for e in rows]

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/vlans")
def list_vlans(organization_id:str,site_id:str,q:str="",status:str|None=None,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);query=select(VLAN).where(VLAN.site_id==site_id)
    if q.strip():query=query.where(VLAN.name.ilike(f"%{q.strip()}%"))
    if status:query=query.where(VLAN.status==status)
    items=db.scalars(query.order_by(VLAN.number)).all();result=[]
    for x in items:result.append({"id":x.id,"number":x.number,"name":x.name,"status":x.status,"purpose":x.purpose,"description":x.description,"subnetCount":db.scalar(select(func.count(Subnet.id)).where(Subnet.vlan_id==x.id)) or 0,"deviceCount":db.scalar(select(func.count(Interface.id)).where(Interface.vlan_id==x.id)) or 0})
    return result

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/vlans",status_code=201)
def create_vlan(organization_id:str,site_id:str,data:VLANIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));site_for_org(db,site_id,organization_id)
    if data.status not in {"active","planned","deprecated","disabled"}:raise HTTPException(422,"Invalid VLAN status.")
    item=VLAN(site_id=site_id,number=data.number,name=data.name.strip(),status=data.status,purpose=data.purpose,description=data.description);db.add(item);db.flush();db.add(VLANEvent(vlan_id=item.id,new_status=item.status,changed_by=user.id,note="VLAN created"))
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"That VLAN ID is already used at this site.") from exc
    return {"id":item.id,"number":item.number,"name":item.name,"purpose":item.purpose}

@app.patch("/api/v1/organizations/{organization_id}/vlans/{vlan_id}/status")
def update_vlan_status(organization_id:str,vlan_id:str,data:VLANStatusIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));item=db.scalar(select(VLAN).join(Site).where(VLAN.id==vlan_id,Site.organization_id==organization_id))
    if not item:raise HTTPException(404,"VLAN not found.")
    if data.status not in {"active","planned","deprecated","disabled"}:raise HTTPException(422,"Invalid VLAN status.")
    previous=item.status;item.status=data.status;db.add(VLANEvent(vlan_id=item.id,previous_status=previous,new_status=item.status,changed_by=user.id,note=data.note[:300]));db.commit();return {"id":item.id,"status":item.status}

@app.get("/api/v1/organizations/{organization_id}/vlans/{vlan_id}/history")
def vlan_history(organization_id:str,vlan_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);item=db.scalar(select(VLAN).join(Site).where(VLAN.id==vlan_id,Site.organization_id==organization_id))
    if not item:raise HTTPException(404,"VLAN not found.")
    rows=db.scalars(select(VLANEvent).where(VLANEvent.vlan_id==vlan_id).order_by(VLANEvent.changed_at.desc())).all();return [{"id":x.id,"previousStatus":x.previous_status,"newStatus":x.new_status,"changedBy":x.changed_by,"changedAt":x.changed_at,"note":x.note} for x in rows]

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/devices")
def list_devices(organization_id:str,site_id:str,q:str="",category:str|None=None,limit:int=Query(100,ge=1,le=500),offset:int=Query(0,ge=0),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);query=select(Device).where(Device.site_id==site_id)
    if q.strip():query=query.where(Device.name.ilike(f"%{q.strip()}%")|Device.hostname.ilike(f"%{q.strip()}%")|Device.management_ip.ilike(f"%{q.strip()}%"))
    if category:query=query.where(Device.category==category)
    items=db.scalars(query.order_by(Device.name).limit(limit).offset(offset)).all();return [{"id":x.id,"name":x.name,"hostname":x.hostname,"category":x.category,"topologyGroup":x.topology_group,"vendor":x.vendor,"model":x.model,"serialNumber":x.serial_number,"macAddress":x.mac_address,"managementIp":x.management_ip,"location":x.location,"rackInformation":x.rack_information,"status":x.status,"firmwareVersion":x.firmware_version,"purchaseInformation":x.purchase_information,"notes":x.notes} for x in items]

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/devices",status_code=201)
def create_device(organization_id:str,site_id:str,data:DeviceIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));site_for_org(db,site_id,organization_id)
    if data.management_ip:ip_value(data.management_ip)
    if data.mac_address and not re.fullmatch(r"(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}",data.mac_address):raise HTTPException(422,"MAC address must use the format aa:bb:cc:dd:ee:ff.")
    if data.category.lower() not in {"router","switch","firewall","server","access_point","other"}:raise HTTPException(422,"Choose a supported device category.")
    item=Device(site_id=site_id,name=data.name.strip(),hostname=data.hostname.strip(),category=data.category.lower(),topology_group=data.topology_group.strip() or "default",vendor=data.vendor.strip(),model=data.model.strip(),serial_number=data.serial_number.strip(),mac_address=data.mac_address.lower() if data.mac_address else None,management_ip=str(ip_value(data.management_ip)) if data.management_ip else None,location=data.location,rack_information=data.rack_information,firmware_version=data.firmware_version,purchase_information=data.purchase_information,notes=data.notes);db.add(item);db.commit();return {"id":item.id,"name":item.name,"hostname":item.hostname,"category":item.category,"managementIp":item.management_ip,"status":item.status}

@app.patch("/api/v1/organizations/{organization_id}/devices/{device_id}")
def update_device(organization_id:str,device_id:str,data:DeviceUpdateIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));item=db.scalar(select(Device).join(Site).where(Device.id==device_id,Site.organization_id==organization_id))
    if not item:raise HTTPException(404,"Device not found.")
    values=data.model_dump(exclude_unset=True)
    if values.get("category") and values["category"] not in {"router","switch","firewall","server","access_point","other"}:raise HTTPException(422,"Choose a supported device category.")
    if values.get("management_ip"):values["management_ip"]=str(ip_value(values["management_ip"]))
    if values.get("mac_address") and not re.fullmatch(r"(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}",values["mac_address"]):raise HTTPException(422,"MAC address must use the format aa:bb:cc:dd:ee:ff.")
    if values.get("status") and values["status"] not in {"unknown","up","down","maintenance","disabled"}:raise HTTPException(422,"Invalid device status.")
    for key,value in values.items():setattr(item,key,value.lower() if key in {"category","mac_address"} and value else value)
    db.commit();return {"id":item.id,"name":item.name,"hostname":item.hostname,"category":item.category,"managementIp":item.management_ip,"status":item.status}

@app.get("/api/v1/organizations/{organization_id}/devices/{device_id}/interfaces")
def list_interfaces(organization_id:str,device_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);device=db.scalar(select(Device).join(Site).where(Device.id==device_id,Site.organization_id==organization_id))
    if not device:raise HTTPException(404,"Device not found.")
    return [{"id":x.id,"name":x.name,"type":x.interface_type,"macAddress":x.mac_address,"ipAddress":x.ip_address,"vlanId":x.vlan_id,"speedMbps":x.speed_mbps,"duplex":x.duplex,"adminState":x.admin_state,"description":x.description} for x in db.scalars(select(Interface).where(Interface.device_id==device_id).order_by(Interface.name)).all()]

@app.post("/api/v1/organizations/{organization_id}/devices/{device_id}/interfaces",status_code=201)
def create_interface(organization_id:str,device_id:str,data:InterfaceIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));device=db.scalar(select(Device).join(Site).where(Device.id==device_id,Site.organization_id==organization_id))
    if not device:raise HTTPException(404,"Device not found.")
    if data.mac_address and not re.fullmatch(r"(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}",data.mac_address):raise HTTPException(422,"MAC address must use the format aa:bb:cc:dd:ee:ff.")
    if data.admin_state not in {"up","down","disabled","unknown"}:raise HTTPException(422,"Invalid interface status.")
    if data.duplex not in {"full","half","auto","unknown"}:raise HTTPException(422,"Invalid duplex setting.")
    if data.vlan_id and not db.scalar(select(VLAN).where(VLAN.id==data.vlan_id,VLAN.site_id==device.site_id)):raise HTTPException(404,"VLAN not found at this device site.")
    item=Interface(device_id=device_id,name=data.name.strip(),interface_type=data.interface_type,mac_address=data.mac_address.lower() if data.mac_address else None,ip_address=str(ip_value(data.ip_address)) if data.ip_address else None,vlan_id=data.vlan_id,speed_mbps=data.speed_mbps,duplex=data.duplex,admin_state=data.admin_state,description=data.description);db.add(item)
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"Interface name already exists on this device.") from exc
    return {"id":item.id,"name":item.name,"type":item.interface_type,"macAddress":item.mac_address,"ipAddress":item.ip_address,"vlanId":item.vlan_id,"speedMbps":item.speed_mbps,"duplex":item.duplex,"adminState":item.admin_state}

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/topology")
def topology(organization_id:str,site_id:str,q:str="",category:str|None=None,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);query=select(Device).where(Device.site_id==site_id)
    if category:query=query.where(Device.category==category)
    if q.strip():query=query.where(Device.name.ilike(f"%{q.strip()}%")|Device.hostname.ilike(f"%{q.strip()}%")|Device.management_ip.ilike(f"%{q.strip()}%"))
    devices=db.scalars(query.order_by(Device.name)).all();device_ids=[x.id for x in devices];interfaces=db.scalars(select(Interface).where(Interface.device_id.in_(device_ids))).all() if device_ids else [];interface_ids=[x.id for x in interfaces];links=db.scalars(select(TopologyLink).where(TopologyLink.site_id==site_id,TopologyLink.source_interface_id.in_(interface_ids),TopologyLink.target_interface_id.in_(interface_ids))).all() if interface_ids else []
    return {"nodes":[{"id":x.id,"name":x.name,"hostname":x.hostname,"category":x.category,"group":x.topology_group,"managementIp":x.management_ip,"status":x.status} for x in devices],"interfaces":[{"id":x.id,"deviceId":x.device_id,"name":x.name,"type":x.interface_type,"vlanId":x.vlan_id,"ipAddress":x.ip_address,"speedMbps":x.speed_mbps,"duplex":x.duplex,"status":x.admin_state} for x in interfaces],"links":[{"id":x.id,"sourceInterfaceId":x.source_interface_id,"targetInterfaceId":x.target_interface_id,"type":x.link_type,"description":x.description} for x in links]}

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/topology/export")
def export_topology(organization_id:str,site_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    return topology(organization_id,site_id,user=user,db=db)

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/topology/links",status_code=201)
def add_topology_link(organization_id:str,site_id:str,data:LinkIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));site_for_org(db,site_id,organization_id);items=db.scalars(select(Interface).join(Device).where(Interface.id.in_([data.source_interface_id,data.target_interface_id]),Device.site_id==site_id)).all()
    if len(items)!=2 or data.source_interface_id==data.target_interface_id:raise HTTPException(422,"Both interfaces must be different and belong to devices at this site.")
    link=TopologyLink(site_id=site_id,source_interface_id=data.source_interface_id,target_interface_id=data.target_interface_id,link_type=data.link_type,description=data.description);db.add(link)
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"This topology link is already recorded.") from exc
    return {"id":link.id,"sourceInterfaceId":link.source_interface_id,"targetInterfaceId":link.target_interface_id,"type":link.link_type}

@app.patch("/api/v1/organizations/{organization_id}/sites/{site_id}/topology/links/{link_id}")
def update_topology_link(organization_id:str,site_id:str,link_id:str,data:LinkUpdateIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));site_for_org(db,site_id,organization_id);link=db.scalar(select(TopologyLink).where(TopologyLink.id==link_id,TopologyLink.site_id==site_id))
    if not link:raise HTTPException(404,"Topology link not found.")
    items=db.scalars(select(Interface).join(Device).where(Interface.id.in_([data.source_interface_id,data.target_interface_id]),Device.site_id==site_id)).all()
    if len(items)!=2 or data.source_interface_id==data.target_interface_id:raise HTTPException(422,"Both interfaces must be different and belong to devices at this site.")
    link.source_interface_id=data.source_interface_id;link.target_interface_id=data.target_interface_id;link.link_type=data.link_type;link.description=data.description;db.commit()
    return {"id":link.id,"sourceInterfaceId":link.source_interface_id,"targetInterfaceId":link.target_interface_id,"type":link.link_type,"description":link.description}

@app.delete("/api/v1/organizations/{organization_id}/sites/{site_id}/topology/links/{link_id}",status_code=204)
def delete_topology_link(organization_id:str,site_id:str,link_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));site_for_org(db,site_id,organization_id);link=db.scalar(select(TopologyLink).where(TopologyLink.id==link_id,TopologyLink.site_id==site_id))
    if not link:raise HTTPException(404,"Topology link not found.")
    db.delete(link);db.commit()

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/services")
def list_services(organization_id:str,site_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);return [{"id":x.id,"kind":x.kind,"name":x.name,"serverAddress":x.server_address,"domainOrScope":x.domain_or_scope,"records":x.records,"operationalState":x.operational_state,"lastVerifiedAt":x.last_verified_at,"notes":x.notes} for x in db.scalars(select(ServiceDocument).where(ServiceDocument.site_id==site_id).order_by(ServiceDocument.name)).all()]

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/services",status_code=201)
def document_service(organization_id:str,site_id:str,data:ServiceIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));site_for_org(db,site_id,organization_id)
    if data.kind.lower() not in {"dhcp","dns"}:raise HTTPException(422,"Service kind must be DHCP or DNS.")
    if data.operational_state!="documentation_only":raise HTTPException(422,"This API records DHCP/DNS documentation only; it does not configure or verify a live service.")
    if data.server_address:ip_value(data.server_address)
    item=ServiceDocument(site_id=site_id,kind=data.kind.lower(),name=data.name,server_address=data.server_address,domain_or_scope=data.domain_or_scope,records=data.records,notes=data.notes,operational_state="documentation_only");db.add(item);db.commit();return {"id":item.id,"kind":item.kind,"name":item.name,"serverAddress":item.server_address,"domainOrScope":item.domain_or_scope,"records":item.records,"operationalState":item.operational_state,"note":"Documentation record only. NetScope has not configured or probed a DHCP/DNS server."}

@app.post("/api/v1/organizations/{organization_id}/devices/{device_id}/check")
def check_device(organization_id:str,device_id:str,method:str=Query("tcp",pattern="^(tcp|icmp)$"),port:int=Query(443,ge=1,le=65535),timeout_seconds:int=Query(3,ge=1,le=10),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));device=db.scalar(select(Device).join(Site).where(Device.id==device_id,Site.organization_id==organization_id))
    if not device or not device.management_ip:raise HTTPException(404,"Device or management IP not found.")
    address=ip_value(device.management_ip);started=time.monotonic();state="down";detail="Connection timed out or was refused."
    if method=="tcp":
        try:
            with socket.create_connection((str(address),port),timeout=timeout_seconds):state="up";detail=f"TCP port {port} accepted a connection."
        except OSError as exc:detail=f"{type(exc).__name__}: {str(exc)[:400]}"
    else:
        executable=shutil.which("ping")
        if not executable:detail="ICMP check unavailable: no ping executable is installed."
        else:
            command=[executable,"-n","1","-w",str(timeout_seconds*1000),str(address)] if platform.system()=="Windows" else [executable,"-c","1","-W",str(timeout_seconds),str(address)]
            try:
                result=subprocess.run(command,capture_output=True,text=True,timeout=timeout_seconds+2,check=False)
                state="up" if result.returncode==0 else "down";detail="ICMP echo reply received." if state=="up" else (result.stderr.strip() or "No ICMP echo reply received.")[:400]
            except (OSError,subprocess.TimeoutExpired) as exc:detail=f"ICMP check unavailable: {type(exc).__name__}."
    previous=device.status;elapsed=round((time.monotonic()-started)*1000);record=NetworkCheck(device_id=device.id,state=state,response_ms=elapsed if state=="up" else None,detail=detail,method=method);device.status=state;db.add(record)
    if state=="down" and previous!="down":db.add(DeviceAlert(device_id=device.id,detail=detail))
    if state=="up" and previous=="down":
        alert=db.scalar(select(DeviceAlert).where(DeviceAlert.device_id==device.id,DeviceAlert.state=="open").order_by(DeviceAlert.triggered_at.desc()))
        if alert:alert.state="resolved";alert.resolved_at=datetime.now(timezone.utc)
    db.commit();return {"id":record.id,"deviceId":device.id,"state":state,"method":method,"responseMs":record.response_ms,"checkedAt":record.checked_at,"detail":detail}

@app.get("/api/v1/organizations/{organization_id}/devices/{device_id}/checks")
def device_checks(organization_id:str,device_id:str,limit:int=Query(100,ge=1,le=500),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);device=db.scalar(select(Device).join(Site).where(Device.id==device_id,Site.organization_id==organization_id))
    if not device:raise HTTPException(404,"Device not found.")
    rows=db.scalars(select(NetworkCheck).where(NetworkCheck.device_id==device_id).order_by(NetworkCheck.checked_at.desc()).limit(limit)).all();return [{"id":x.id,"state":x.state,"method":x.method,"checkedAt":x.checked_at,"responseMs":x.response_ms,"detail":x.detail} for x in rows]

@app.get("/api/v1/organizations/{organization_id}/alerts")
def list_device_alerts(organization_id:str,limit:int=Query(100,ge=1,le=500),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);rows=db.scalars(select(DeviceAlert).join(Device).join(Site).where(Site.organization_id==organization_id).order_by(DeviceAlert.triggered_at.desc()).limit(limit)).all()
    return [{"id":x.id,"deviceId":x.device_id,"state":x.state,"detail":x.detail,"triggeredAt":x.triggered_at,"resolvedAt":x.resolved_at,"acknowledgedAt":x.acknowledged_at,"acknowledgedBy":x.acknowledged_by} for x in rows]

@app.post("/api/v1/organizations/{organization_id}/alerts/{alert_id}/acknowledge")
def acknowledge_alert(organization_id:str,alert_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","network_administrator","network_engineer","technician"));alert=db.scalar(select(DeviceAlert).join(Device).join(Site).where(DeviceAlert.id==alert_id,Site.organization_id==organization_id))
    if not alert:raise HTTPException(404,"Device alert not found.")
    alert.acknowledged_at=datetime.now(timezone.utc);alert.acknowledged_by=user.id;db.commit();return {"id":alert.id,"acknowledgedAt":alert.acknowledged_at}
