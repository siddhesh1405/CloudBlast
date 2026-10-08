import boto3

AWS_PROFILE = "cloudblast"
AWS_REGION = "eu-north-1"

VPC_ID = "vpc-0e2029427b6d671a7"

#AWS Session Creation
def create_aws_session():
    """Create a boto3 session using the specified AWS profile and region."""
    session = boto3.Session(profile_name=AWS_PROFILE, region_name=AWS_REGION)
    return session


# VPC Discovery
def discover_vpc(session):
    """Discover the CloudBlast VPC."""
    ec2 = session.client("ec2")
    response = ec2.describe_vpcs(VpcIds=[VPC_ID])
    vpcs = response["Vpcs"]
    if not vpcs:
        print(f"No VPC found with ID '{VPC_ID}'")
        return None
    vpc = vpcs[0]
    print(f"Discovered VPC: {vpc['VpcId']}, CIDR: {vpc['CidrBlock']}, State: {vpc['State']}")
    return vpc


# Subnet Discovery
def discover_subnets(session, vpc_id):
    """Discover subnets in the specified VPC."""
    ec2 = session.client("ec2")
    response = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])
    subnets = response["Subnets"]
    if not subnets:
        print(f"No subnets found in VPC '{vpc_id}'")
        return []
    for subnet in subnets:
        print(f"Discovered Subnet: {subnet['SubnetId']}, CIDR: {subnet['CidrBlock']}, Availability Zone: {subnet['AvailabilityZone']}, State: {subnet['State']}, VPC ID: {subnet['VpcId']}")
    return subnets

# Internet Gateway Discovery
def discover_internet_gateways(session, vpc_id):
    """Discover internet gateways attached to the specified VPC."""
    ec2 = session.client("ec2")
    response = ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [vpc_id]}])
    internet_gateways = response["InternetGateways"]

    if not internet_gateways:
        print(f"No internet gateways found attached to VPC '{vpc_id}'")
        return []
    for igw in internet_gateways:
        print(f"Discovered Internet Gateway: {igw['InternetGatewayId']}") 

        for attachment in igw.get("Attachments", []):
            print(f"  Attached to VPC: {attachment['VpcId']}, State: {attachment['State']}")
    return internet_gateways

# Route Table Discovery
def discover_route_tables(session, vpc_id):
    """Discover route tables in the specified VPC."""
    ec2 = session.client("ec2")

    response = ec2.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])

    route_tables = response["RouteTables"]
    if not route_tables:
        print(f"No route tables found in VPC '{vpc_id}'")
        return []
    for route_table in route_tables:
        print(f"Discovered Route Table: {route_table['RouteTableId']}, VPC ID: {route_table['VpcId']}")

        for association in route_table.get("Associations", []):
            subnet_id = association.get("SubnetId")
            if subnet_id:
                print(f"  Associated with Subnet: {subnet_id}")
       
    for route in route_table.get("Routes", []):
       destination = route.get("DestinationCidrBlock")

       if destination:
            gateway= route.get("GatewayId","local")
            print(f"Route:{destination}-> {gateway}")
    print()

    return route_tables



def build_dependency_map(vpc,subnets,internet_gateways):
    """Build a dependency map between discovered AWS resources."""
    dependency_map = {
       "resources": [],
       "dependencies": []
    }

    dependency_map["resources"].append({    
   
        "type": "VPC",
        "id": vpc["VpcId"],
        "cidr": vpc["CidrBlock"],
        "state": vpc["State"]
    })

    #subnets and their dependencies
    for subnet in subnets:
        dependency_map["resources"].append({
            "type": "Subnet",
            "id": subnet["SubnetId"],
            "cidr": subnet["CidrBlock"],
            "state": subnet["State"]
        })
        dependency_map["dependencies"].append({
            "source": subnet["SubnetId"],
            "source_type": "Subnet",
            "target": vpc["VpcId"],
            "target_type": "VPC",
            "relationship": "belongs_to"
        })

    #internet gateways and their dependencies
    for igw in internet_gateways:
        dependency_map["resources"].append({
                "type": "InternetGateway",
                "id": igw["InternetGatewayId"],
            })
        dependency_map["dependencies"].append({
                "source": igw["InternetGatewayId"],
                "source_type": "InternetGateway",
                "target": vpc["VpcId"],
                "target_type": "VPC",
                "relationship": "attached_to"
})
    return dependency_map
    

if __name__ == "__main__":
    session = create_aws_session()
    print(f"Created AWS session with profile '{AWS_PROFILE}' in region '{AWS_REGION}'")

    vpc = discover_vpc(session)
    if vpc:

        subnets = discover_subnets(session, vpc['VpcId'])

        internet_gateways = discover_internet_gateways(session, vpc['VpcId'])

        route_tables = discover_route_tables(session, vpc['VpcId'])

        dependency_map = build_dependency_map(vpc, subnets, internet_gateways)

        print("Dependency Map:")
        for resource in dependency_map["resources"]:
            print(f"  {resource['type']}: {resource['id']}")
        for dependency in dependency_map["dependencies"]:
            print(f"{dependency['source_type']} {dependency['source']} --[{dependency['relationship']}]--> {dependency['target_type']} {dependency['target']}")