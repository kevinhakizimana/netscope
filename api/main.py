from __future__ import annotations
import ipaddress, re, socket, time
from datetime import datetime, timezone
from uuid import uuid4
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select, and_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from database import Base, engine, get_db, settings
from models import Device, Interface, IPAddress, Membership, NetworkCheck, Organization, ServiceDocument, Site, Subnet, TopologyLink, User, VLAN
from security import current_user, hash_password, issue_token, verify_password
from ipam import subnet_details

if len(settings.jwt_secret) < 32:
    raise RuntimeError("JWT_SECRET must contain at least 32 characters.")
Base.metadata.create_all(engine)
app=FastAPI(title="NetScope API",version="0.1.0-alpha",description="Organization-scoped network inventory, IPAM, VLAN, topology, monitoring, and DHCP/DNS documentation API.")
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

def member(db:Session,user:User,organization_id:str,roles:tuple[str,...]=("owner","administrator","technician","viewer"))->Membership:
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
class SiteIn(BaseModel): name:str=Field(min_length=2,max_length=120);address:str|None=None;timezone:str="UTC";notes:str=""
class SubnetIn(BaseModel): cidr:str;name:str=Field(min_length=1,max_length=120);gateway:str|None=None;vlan_id:str|None=None;description:str=""
class AddressIn(BaseModel): address:str;hostname:str="";status:str="reserved";device_id:str|None=None;description:str=""
class VLANIn(BaseModel): number:int=Field(ge=1,le=4094);name:str;purpose:str="general";description:str=""
class DeviceIn(BaseModel): name:str;hostname:str="";category:str="switch";vendor:str="";model:str="";serial_number:str="";management_ip:str|None=None;notes:str=""
class InterfaceIn(BaseModel): name:str;mac_address:str|None=None;ip_address:str|None=None;vlan_id:str|None=None;speed_mbps:int|None=Field(default=None,ge=1);admin_state:str="up";description:str=""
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

@app.get("/api/v1/organizations/{organization_id}/sites")
def list_sites(organization_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);return [{"id":x.id,"name":x.name,"address":x.address,"timezone":x.timezone,"notes":x.notes} for x in db.scalars(select(Site).where(Site.organization_id==organization_id).order_by(Site.name)).all()]

@app.post("/api/v1/organizations/{organization_id}/sites",status_code=201)
def create_site(organization_id:str,data:SiteIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","technician"));item=Site(organization_id=organization_id,name=data.name.strip(),address=data.address,timezone=data.timezone,notes=data.notes);db.add(item);db.commit();return {"id":item.id,"name":item.name,"address":item.address,"timezone":item.timezone}

@app.get("/api/v1/organizations/{organization_id}/subnets/calculate")
def calculate_subnet(organization_id:str,cidr:str=Query(min_length=3,max_length=64),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);return subnet_details(cidr)

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/subnets")
def list_subnets(organization_id:str,site_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);return [{"id":x.id,"siteId":x.site_id,"cidr":x.cidr,"name":x.name,"gateway":x.gateway,"vlanId":x.vlan_id,"description":x.description,**subnet_details(x.cidr)} for x in db.scalars(select(Subnet).where(Subnet.site_id==site_id).order_by(Subnet.cidr)).all()]

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/subnets",status_code=201)
def create_subnet(organization_id:str,site_id:str,data:SubnetIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","technician"));site_for_org(db,site_id,organization_id);net=network(data.cidr)
    existing=db.scalars(select(Subnet).where(Subnet.site_id==site_id)).all()
    if any(network(x.cidr).version==net.version and network(x.cidr).overlaps(net) for x in existing):raise HTTPException(409,"This subnet overlaps an existing subnet at the site.")
    if data.gateway:
        gateway=ip_value(data.gateway)
        if gateway not in net:raise HTTPException(422,"The gateway must be inside this subnet.")
    item=Subnet(site_id=site_id,cidr=net.with_prefixlen,name=data.name.strip(),gateway=data.gateway,vlan_id=data.vlan_id,description=data.description);db.add(item)
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"Subnet already exists.") from exc
    return {"id":item.id,"siteId":item.site_id,"cidr":item.cidr,"name":item.name,"gateway":item.gateway,**subnet_details(item.cidr)}

@app.get("/api/v1/organizations/{organization_id}/subnets/{subnet_id}/addresses")
def list_addresses(organization_id:str,subnet_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);subnet=db.scalar(select(Subnet).join(Site).where(Subnet.id==subnet_id,Site.organization_id==organization_id))
    if not subnet:raise HTTPException(404,"Subnet not found.")
    return [{"id":x.id,"subnetId":x.subnet_id,"address":x.address,"hostname":x.hostname,"status":x.status,"deviceId":x.device_id,"description":x.description} for x in db.scalars(select(IPAddress).where(IPAddress.subnet_id==subnet_id).order_by(IPAddress.address)).all()]

@app.post("/api/v1/organizations/{organization_id}/subnets/{subnet_id}/addresses",status_code=201)
def reserve_address(organization_id:str,subnet_id:str,data:AddressIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","technician"));subnet=db.scalar(select(Subnet).join(Site).where(Subnet.id==subnet_id,Site.organization_id==organization_id))
    if not subnet:raise HTTPException(404,"Subnet not found.")
    address=ip_value(data.address);net=network(subnet.cidr)
    if address not in net:raise HTTPException(422,"IP address is outside this subnet.")
    if data.status not in {"available","reserved","assigned","excluded"}:raise HTTPException(422,"Invalid IP address state.")
    if data.device_id and not db.scalar(select(Device).join(Site).where(Device.id==data.device_id,Site.organization_id==organization_id)):raise HTTPException(404,"Device not found in this organization.")
    item=IPAddress(subnet_id=subnet_id,address=str(address),hostname=data.hostname.strip(),status=data.status,device_id=data.device_id,description=data.description);db.add(item)
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"This IP address is already recorded in the subnet.") from exc
    return {"id":item.id,"subnetId":item.subnet_id,"address":item.address,"hostname":item.hostname,"status":item.status,"deviceId":item.device_id}

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/vlans")
def list_vlans(organization_id:str,site_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);return [{"id":x.id,"number":x.number,"name":x.name,"purpose":x.purpose,"description":x.description} for x in db.scalars(select(VLAN).where(VLAN.site_id==site_id).order_by(VLAN.number)).all()]

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/vlans",status_code=201)
def create_vlan(organization_id:str,site_id:str,data:VLANIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","technician"));site_for_org(db,site_id,organization_id);item=VLAN(site_id=site_id,number=data.number,name=data.name.strip(),purpose=data.purpose,description=data.description);db.add(item)
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"That VLAN ID is already used at this site.") from exc
    return {"id":item.id,"number":item.number,"name":item.name,"purpose":item.purpose}

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/devices")
def list_devices(organization_id:str,site_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);items=db.scalars(select(Device).where(Device.site_id==site_id).order_by(Device.name)).all();return [{"id":x.id,"name":x.name,"hostname":x.hostname,"category":x.category,"vendor":x.vendor,"model":x.model,"serialNumber":x.serial_number,"managementIp":x.management_ip,"status":x.status,"notes":x.notes} for x in items]

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/devices",status_code=201)
def create_device(organization_id:str,site_id:str,data:DeviceIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","technician"));site_for_org(db,site_id,organization_id)
    if data.management_ip:ip_value(data.management_ip)
    item=Device(site_id=site_id,name=data.name.strip(),hostname=data.hostname.strip(),category=data.category,vendor=data.vendor,model=data.model,serial_number=data.serial_number,management_ip=data.management_ip,notes=data.notes);db.add(item);db.commit();return {"id":item.id,"name":item.name,"hostname":item.hostname,"category":item.category,"managementIp":item.management_ip,"status":item.status}

@app.get("/api/v1/organizations/{organization_id}/devices/{device_id}/interfaces")
def list_interfaces(organization_id:str,device_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);device=db.scalar(select(Device).join(Site).where(Device.id==device_id,Site.organization_id==organization_id))
    if not device:raise HTTPException(404,"Device not found.")
    return [{"id":x.id,"name":x.name,"macAddress":x.mac_address,"ipAddress":x.ip_address,"vlanId":x.vlan_id,"speedMbps":x.speed_mbps,"adminState":x.admin_state,"description":x.description} for x in db.scalars(select(Interface).where(Interface.device_id==device_id).order_by(Interface.name)).all()]

@app.post("/api/v1/organizations/{organization_id}/devices/{device_id}/interfaces",status_code=201)
def create_interface(organization_id:str,device_id:str,data:InterfaceIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","technician"));device=db.scalar(select(Device).join(Site).where(Device.id==device_id,Site.organization_id==organization_id))
    if not device:raise HTTPException(404,"Device not found.")
    if data.ip_address:ip_value(data.ip_address)
    if data.mac_address and not re.fullmatch(r"(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}",data.mac_address):raise HTTPException(422,"MAC address must use the format aa:bb:cc:dd:ee:ff.")
    item=Interface(device_id=device_id,name=data.name.strip(),mac_address=data.mac_address.lower() if data.mac_address else None,ip_address=data.ip_address,vlan_id=data.vlan_id,speed_mbps=data.speed_mbps,admin_state=data.admin_state,description=data.description);db.add(item)
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"Interface name already exists on this device.") from exc
    return {"id":item.id,"name":item.name,"macAddress":item.mac_address,"ipAddress":item.ip_address,"vlanId":item.vlan_id,"adminState":item.admin_state}

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/topology")
def topology(organization_id:str,site_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);devices=db.scalars(select(Device).where(Device.site_id==site_id)).all();interfaces=db.scalars(select(Interface).join(Device).where(Device.site_id==site_id)).all();links=db.scalars(select(TopologyLink).where(TopologyLink.site_id==site_id)).all();return {"nodes":[{"id":x.id,"name":x.name,"category":x.category,"managementIp":x.management_ip,"status":x.status} for x in devices],"interfaces":[{"id":x.id,"deviceId":x.device_id,"name":x.name,"vlanId":x.vlan_id,"ipAddress":x.ip_address} for x in interfaces],"links":[{"id":x.id,"sourceInterfaceId":x.source_interface_id,"targetInterfaceId":x.target_interface_id,"type":x.link_type,"description":x.description} for x in links]}

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/topology/links",status_code=201)
def add_topology_link(organization_id:str,site_id:str,data:LinkIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","technician"));site_for_org(db,site_id,organization_id);items=db.scalars(select(Interface).join(Device).where(Interface.id.in_([data.source_interface_id,data.target_interface_id]),Device.site_id==site_id)).all()
    if len(items)!=2 or data.source_interface_id==data.target_interface_id:raise HTTPException(422,"Both interfaces must be different and belong to devices at this site.")
    link=TopologyLink(site_id=site_id,source_interface_id=data.source_interface_id,target_interface_id=data.target_interface_id,link_type=data.link_type,description=data.description);db.add(link)
    try:db.commit()
    except IntegrityError as exc:db.rollback();raise HTTPException(409,"This topology link is already recorded.") from exc
    return {"id":link.id,"sourceInterfaceId":link.source_interface_id,"targetInterfaceId":link.target_interface_id,"type":link.link_type}

@app.get("/api/v1/organizations/{organization_id}/sites/{site_id}/services")
def list_services(organization_id:str,site_id:str,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);site_for_org(db,site_id,organization_id);return [{"id":x.id,"kind":x.kind,"name":x.name,"serverAddress":x.server_address,"domainOrScope":x.domain_or_scope,"records":x.records,"operationalState":x.operational_state,"lastVerifiedAt":x.last_verified_at,"notes":x.notes} for x in db.scalars(select(ServiceDocument).where(ServiceDocument.site_id==site_id).order_by(ServiceDocument.name)).all()]

@app.post("/api/v1/organizations/{organization_id}/sites/{site_id}/services",status_code=201)
def document_service(organization_id:str,site_id:str,data:ServiceIn,user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","technician"));site_for_org(db,site_id,organization_id)
    if data.kind.lower() not in {"dhcp","dns"}:raise HTTPException(422,"Service kind must be DHCP or DNS.")
    if data.operational_state!="documentation_only":raise HTTPException(422,"This API records DHCP/DNS documentation only; it does not configure or verify a live service.")
    if data.server_address:ip_value(data.server_address)
    item=ServiceDocument(site_id=site_id,kind=data.kind.lower(),name=data.name,server_address=data.server_address,domain_or_scope=data.domain_or_scope,records=data.records,notes=data.notes,operational_state="documentation_only");db.add(item);db.commit();return {"id":item.id,"kind":item.kind,"name":item.name,"serverAddress":item.server_address,"domainOrScope":item.domain_or_scope,"records":item.records,"operationalState":item.operational_state,"note":"Documentation record only. NetScope has not configured or probed a DHCP/DNS server."}

@app.post("/api/v1/organizations/{organization_id}/devices/{device_id}/check")
def check_device(organization_id:str,device_id:str,port:int=Query(443,ge=1,le=65535),timeout_seconds:int=Query(3,ge=1,le=10),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id,("owner","administrator","technician"));device=db.scalar(select(Device).join(Site).where(Device.id==device_id,Site.organization_id==organization_id))
    if not device or not device.management_ip:raise HTTPException(404,"Device or management IP not found.")
    started=time.monotonic();state="down";detail="Connection timed out or was refused."
    try:
        with socket.create_connection((device.management_ip,port),timeout=timeout_seconds):state="up";detail=f"TCP port {port} accepted a connection."
    except OSError as exc:detail=f"{type(exc).__name__}: {str(exc)[:400]}"
    elapsed=round((time.monotonic()-started)*1000);record=NetworkCheck(device_id=device.id,state=state,response_ms=elapsed if state=="up" else None,detail=detail);device.status=state;db.add(record);db.commit();return {"id":record.id,"deviceId":device.id,"state":state,"responseMs":record.response_ms,"checkedAt":record.checked_at,"detail":detail}

@app.get("/api/v1/organizations/{organization_id}/devices/{device_id}/checks")
def device_checks(organization_id:str,device_id:str,limit:int=Query(100,ge=1,le=500),user:User=Depends(current_user),db:Session=Depends(get_db)):
    member(db,user,organization_id);device=db.scalar(select(Device).join(Site).where(Device.id==device_id,Site.organization_id==organization_id))
    if not device:raise HTTPException(404,"Device not found.")
    rows=db.scalars(select(NetworkCheck).where(NetworkCheck.device_id==device_id).order_by(NetworkCheck.checked_at.desc()).limit(limit)).all();return [{"id":x.id,"state":x.state,"checkedAt":x.checked_at,"responseMs":x.response_ms,"detail":x.detail} for x in rows]
