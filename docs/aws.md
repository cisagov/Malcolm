# <a name="AWS"></a>Deploying Malcolm on Amazon Web Services (AWS)

* [Deploying Malcolm on Amazon Web Services (AWS)](#AWS)
    - [Installing prerequisites](#AWSPrereqInstall)
    - [Amazon EC2 Instance Types](#AWSInstanceSizing)
    - [Installing Malcolm in an EC2 instance](#AWSEC2)
        + [Instance creation](#AWSEC2Instance)
        + [Malcolm setup](#AWSEC2Install)
        + [Running Malcolm](#AWSEC2Run)
    - [Deploying Malcolm on Amazon Elastic Kubernetes Service (EKS) in Auto Mode](#AWSEKSAuto)
        + [Infrastructure Setup](#AWSEKSAutoInfrastructure)
        + [Malcolm Setup](#AWSEKSAutoMalcolmSetup)
        + [Run and Access Malcolm](#AWSEKSAutoMalcolmAccess)
        + [Monitor Deployment](#AWSEKSAutoMonitor)
        + [Cleanup](#AWSEKSAutoCleanup)
    - [Generating a Malcolm Amazon Machine Image (AMI)](#AWSAMI)
        + [Launching an EC2 instance from the Malcolm AMI](#AWSAMILaunch)
        + [Using MFA](#AWSAMIMFA)
* [Attribution and Disclaimer](#AWSAttribution)

## <a name="AWSPrereqInstall"></a>Installing prerequisites

The sections below make use of various command line tools. Installation may vary from platform to platform; however, this section gives some basic examples of how to install these tools in Linux environments. Not every guide in this document requires each of the following commands.

* [`aws`, the AWS Command Line Interface](https://aws.amazon.com/cli/)

```bash
$ curl -fsSL \
    -o /tmp/awscli.zip \
    "https://awscli.amazonaws.com/awscli-exe-linux-$(uname -m).zip"
$ unzip -d /tmp /tmp/awscli.zip

$ sudo /tmp/aws/install
You can now run: /usr/local/bin/aws --version
$ aws --version
aws-cli/2.26.2 Python/3.13.2 Linux/6.1.0-32-amd64 exe/x86_64.ubuntu.24
```

* [`eksctl`, the official CLI for Amazon EKS](https://eksctl.io/)

```bash
$ curl -fsSL \
    -o /tmp/eksctl.tar.gz \
    "https://github.com/eksctl-io/eksctl/releases/latest/download/eksctl_Linux_$(uname -m | sed 's/^x86_64$/amd64/').tar.gz"
$ tar -xzf /tmp/eksctl.tar.gz -C /tmp && rm /tmp/eksctl.tar.gz
$ sudo mv /tmp/eksctl /usr/local/bin/
$ eksctl version
0.207.0
```

* [`kubectl`, the Kubernetes command line tool](https://kubernetes.io/docs/reference/kubectl/)

```bash
$ curl -fsSL \
    -o /tmp/kubectl \
    "https://dl.k8s.io/release/$(curl -L -s https://dl.k8s.io/release/stable.txt)/bin/linux/$(uname -m | sed 's/^x86_64$/amd64/' | sed 's/^aarch64$/arm64/')/kubectl"
$ chmod 755 /tmp/kubectl
$ sudo mv /tmp/kubectl /usr/local/bin/
$ kubectl version
Client Version: v1.32.3
```

* [`helm`, the package manager for Kubernetes](https://helm.sh/)

```bash
$ curl -fsSL \
    -o /tmp/get_helm.sh \
    https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3
$ chmod 700 /tmp/get_helm.sh
$ /tmp/get_helm.sh
$ helm version
version.BuildInfo{Version:"v3.17.3", GitCommit:"e4da49785aa6e6ee2b86efd5dd9e43400318262b", GitTreeState:"clean", GoVersion:"go1.23.7"}
```

* [`packer`, a tool to build automated machine images](https://developer.hashicorp.com/packer)

```bash
$ PACKER_VERSION="$(curl -fsSL 'https://releases.hashicorp.com/packer/' | grep -Po 'href="/packer/[^"]+"' | sort --version-sort | cut -d'/' -f3 | tail -n 1)"
$ curl -fsSL \
    -o /tmp/packer.zip \
    "https://releases.hashicorp.com/packer/${PACKER_VERSION}/packer_${PACKER_VERSION}_linux_$(uname -m | sed 's/^x86_64$/amd64/' | sed 's/^aarch64$/arm64/').zip"
$ unzip -d /tmp /tmp/packer.zip
$ chmod 755 /tmp/packer
$ sudo mv /tmp/packer /usr/local/bin/
$ packer --version
Packer v1.12.0
```

## <a name="AWSInstanceSizing"></a>Amazon EC2 Instance Types

Malcolm is a resource-intensive tool: instance types should meet Malcolm's [minimum system requirements](system-requirements.md#SystemRequirements). A few AWS EC2 instance types meeting recommended minimum requirements include:

* amd64
    - [c5.9xlarge or c5.4xlarge](https://aws.amazon.com/ec2/instance-types/#Compute_Optimized) (compute optimized); [m6a.4xlarge or t3.2xlarge](https://aws.amazon.com/ec2/instance-types/#General_Purpose) (general purpose)
* arm64
    - [c6g.8xlarge or c6g.4xlarge](https://aws.amazon.com/ec2/instance-types/#Compute_Optimized) (compute optimized); [m6g.4xlarge or t4g.2xlarge](https://aws.amazon.com/ec2/instance-types/#General_Purpose) (general purpose)

## <a name="AWSEC2"></a>Installing Malcolm in an EC2 instance

This section outlines the process of using the [AWS Command Line Interface (CLI)](https://aws.amazon.com/cli/) to instantiate an [EC2](https://aws.amazon.com/ec2/) instance running Malcolm. This section assumes good working knowledge of [Amazon Web Services (AWS)](https://docs.aws.amazon.com/index.html).

### <a name="AWSEC2Instance"></a> Instance creation

These steps are to be run on a Linux, Windows, or macOS system in a command line environment with the [AWS Command Line Interface (AWS CLI)](https://aws.amazon.com/cli/) installed. Users should adjust these steps to their own use cases in terms of naming resources, setting security policies, etc.

* To enable connecting to the instance using [AWS Systems Manager Session Manager](https://docs.aws.amazon.com/prescriptive-guidance/latest/patterns/connect-to-an-amazon-ec2-instance-by-using-session-manager.html), create an [IAM role](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html) for the EC2 instance and attach it to an instance profile

```bash
$ aws iam create-role \
    --role-name EC2-SSM-Role \
    --assume-role-policy-document file://<(cat <<EOF
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {
                "Service": "ec2.amazonaws.com"
            },
            "Action": "sts:AssumeRole"
        }
    ]
}
EOF
)

$ aws iam attach-role-policy \
    --role-name EC2-SSM-Role \
    --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore

$ aws iam create-instance-profile \
    --instance-profile-name EC2-SSM-Role

$ aws iam add-role-to-instance-profile \
    --instance-profile-name EC2-SSM-Role \
    --role-name EC2-SSM-Role
```

* For users planning on connecting to the EC2 instance using SSH, create a [key pair](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-key-pairs.html). This is not necessary for users only connecting to the instance by using [Session Manager](https://docs.aws.amazon.com/prescriptive-guidance/latest/patterns/connect-to-an-amazon-ec2-instance-by-using-session-manager.html).

```bash
$ aws ec2 create-key-pair \
    --key-name malcolm-key \
    --query "KeyMaterial" \
    --output text > ./malcolm-key.pem

$ chmod 600 ./malcolm-key.pem
```

* Create a [security group for the EC2 instance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security-groups.html)

```bash
$ aws ec2 create-security-group \
    --group-name malcolm-sg \
    --description "Malcolm SG"
```

* Set inbound [security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)
    - These rules will allow SSH and HTTPS access from the address(es) specified
        - The SSH port (`22`) may be omitted when only connecting to the instance via [Session Manager](https://docs.aws.amazon.com/prescriptive-guidance/latest/patterns/connect-to-an-amazon-ec2-instance-by-using-session-manager.html)
    - Replace `#.#.#.#` with the public IP address(es) (i.e., addresses which will be allowed to connect to the Malcolm instance via SSH and HTTPS) in the following commands

```bash
$ PUBLIC_IP=#.#.#.#

$ for PORT in 22 443; do \
    aws ec2 authorize-security-group-ingress \
        --group-name malcolm-sg \
        --protocol tcp \
        --port $PORT \
        --cidr $PUBLIC_IP/32; \
done
```

* [Get a list](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/finding-an-ami.html) of Ubuntu Minimal [AMIs](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIs.html)
    - This example uses Ubuntu as the base operating system for the EC2 instance
    - `099720109477` is the account number for Canonical, the producer of Ubuntu
    - Replace `ARCH` with the desired architecture (`amd64` or `arm64`) in the following command
    - Make note of the most recent AMI ID for the next step

```bash
$ aws ec2 describe-images \
    --owners 099720109477 \
    --filters "Name=name,Values=ubuntu-minimal/images/*/ubuntu-noble-24.04-ARCH*" \
    --query "Images[*].[Name,ImageId,CreationDate]" \
    --output text | sort
```

* Launch selected AMI
    - Replace `INSTANCE_TYPE` with the desired instance type in the following command
        + See [EC2 Instance Types](#AWSInstanceSizing) for suggestions
    - Replace `AMI_ID` with the AMI ID from the previous step in the following command
    - Users who skipped the `create-key-pair` step above should omit the `--key-name malcolm-key` argument in the following command
    - The size of the storage volume will vary depending on the amount of data users plan to process and retain in Malcolm. The example here uses 100 GiB; users should adjust as needed for their specific use case.

```bash
$ aws ec2 run-instances \
    --image-id AMI_ID \
    --instance-type INSTANCE_TYPE \
    --key-name malcolm-key \
    --iam-instance-profile Name=EC2-SSM-Role \
    --security-group-ids malcolm-sg \
    --block-device-mappings "[{\"DeviceName\":\"/dev/sda1\",\"Ebs\":{\"VolumeSize\":100,\"VolumeType\":\"gp3\"}}]" \
    --count 1 \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=Malcolm}]"
```

* Get [instance details](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-instances.html) and check its status

```bash
$ aws ec2 describe-instances \
    --filters "Name=tag:Name,Values=Malcolm" \
    --query "Reservations[].Instances[].{ID:InstanceId,IP:PublicIpAddress,State:State.Name}" \
    --output table
```

### <a name="AWSEC2Install"></a> Malcolm setup

The next steps are to be run as the `ubuntu` user *inside* the EC2 instance, either connected via [Session Manager](https://docs.aws.amazon.com/prescriptive-guidance/latest/patterns/connect-to-an-amazon-ec2-instance-by-using-session-manager.html) or via SSH using the key pair created in the first step.

* Verify the current shell is being run as the `ubuntu` user, and switch to it if not

```bash
$ whoami
ssm-user

$ sudo --login --user ubuntu
To run a command as administrator (user "root"), use "sudo <command>".
See "man sudo_root" for details.

ubuntu@ip-#-#-#-#:~$ whoami
ubuntu
```

* Install `curl`, `unzip`, and Python dependencies

```bash
$ sudo apt-get -y update

$ sudo apt-get -y install --no-install-recommends \
    curl \
    unzip \
    python3 \
    python3-dialog \
    python3-dotenv \
    python3-pip \
    python3-ruamel.yaml
```

* [Download](download.md#DownloadDockerImages) the latest Malcolm release ZIP file
    - Navigate a web browser to the [Malcolm releases page]({{ site.github.repository_url }}/releases/latest) and identify the version number of the latest Malcolm release (`{{ site.malcolm.version }}` is used in this example).

```bash
$ curl -OJsSLf https://github.com/cisagov/Malcolm/releases/latest/download/malcolm-{{ site.malcolm.version }}-docker_install.zip

$ ls -l malcolm*.zip
-rw-rw-r-- 1 ubuntu ubuntu 191053 Apr 10 14:26 malcolm-{{ site.malcolm.version }}-docker_install.zip
```

* Extract the Malcolm release ZIP file

```bash
$ unzip malcolm-{{ site.malcolm.version }}-docker_install.zip
Archive:  malcolm-{{ site.malcolm.version }}-docker_install.zip
creating: installer/
…
inflating: install.py              
inflating: malcolm_20251029_140727_d22a504f.README.txt  
inflating: malcolm_20251029_140727_d22a504f.tar.gz  
inflating: malcolm_common.py       
inflating: malcolm_constants.py    
inflating: malcolm_utils.py 
```

* Run `install.py`. Use the following resources to answer the installation and configuration options:
    + [Installation example using Ubuntu 24.04 LTS](ubuntu-install-example.md#UIOpts)
    + [In-depth description of configuration menu items](malcolm-hedgehog-e2e-iso-install.md#MalcolmConfig)

* Pull Malcolm container images
    - Select **Yes** for **Pull Malcolm Images** in the **Malcolm Installation Options** menu, or pull the images manually by running `docker compose --profile malcolm pull` or the [`./scripts/github_image_helper.sh`]({{ site.github.repository_url }}/blob/{{ site.github.build_revision }}/scripts/github_image_helper.sh) convenience script
    - Pulling the container images may take several minutes

* Reboot the instance (`sudo reboot`)
    - This allows the changes to system configuration to take effect
    - After a few minutes, reconnect via Session Manager or SSH

* Set up authentication
    - [Configure authentication](authsetup.md#AuthSetup) using `./scripts/auth_setup` in the Malcolm installation directory.
    - [This example](malcolm-hedgehog-e2e-iso-install.md#MalcolmAuthSetup) can guide users through the remaining prompts.

```bash
$ cd ~/Malcolm

$ ./scripts/auth_setup

all        Configure all authentication-related settings
```

### <a name="AWSEC2Run"></a> Running Malcolm

* Start Malcolm
    - Running `./scripts/start` in the Malcolm installation directory will [start Malcolm](running.md#Starting).
    - Malcolm takes a few minutes to start. During this time users may see text scroll past from the containers' logs that look like error messages. This is normal while Malcolm's services synchronize among themselves.
    - Once Malcolm is running, the start script will output **Started Malcolm** and return to the command prompt.

```bash
$ cd ~/Malcolm

$ ./scripts/start

logstash | [2026-01-16T17:58:33,274][INFO ][logstash.agent           ] Pipelines running {:count=>7, :running_pipelines=>[:"malcolm-output", :"malcolm-input", :"malcolm-filescan", :"malcolm-suricata", :"malcolm-enrichment", :"malcolm-beats", :"malcolm-zeek"], :non_running_pipelines=>[]}

Started Malcolm

Malcolm services can be accessed at https://<IP address>/
------------------------------------------------------------------------------
```

* Check Malcolm's status
    - Running `./scripts/status` in the Malcolm installation directory will display the status of Malcolm's services.

```bash
$ cd ~/Malcolm

$ ./scripts/status
NAME                                   IMAGE                                                     COMMAND                  SERVICE             CREATED         STATUS                   PORTS
malcolm-pipeline-api-1                 ghcr.io/idaholab/malcolm/api:{{ site.malcolm.version }}                      "/usr/bin/tini -- /u…"   api                 8 minutes ago   Up 8 minutes (healthy)   5000/tcp
malcolm-pipeline-arkime-1              ghcr.io/idaholab/malcolm/arkime:{{ site.malcolm.version }}                   "/usr/bin/tini -- /u…"   arkime              8 minutes ago   Up 8 minutes (healthy)   8000/tcp, 8005/tcp, 8081/tcp
malcolm-pipeline-arkime-live-1         ghcr.io/idaholab/malcolm/arkime:{{ site.malcolm.version }}                   "/usr/bin/tini -- /u…"   arkime-live         8 minutes ago   Up 8 minutes (healthy)
malcolm-pipeline-dashboards-1          ghcr.io/idaholab/malcolm/dashboards:{{ site.malcolm.version }}               "/usr/bin/tini -- /u…"   dashboards          8 minutes ago   Up 8 minutes (healthy)   5601/tcp
malcolm-pipeline-dashboards-helper-1   ghcr.io/idaholab/malcolm/dashboards-helper:{{ site.malcolm.version }}        "/usr/bin/tini -- /u…"   dashboards-helper   8 minutes ago   Up 8 minutes (healthy)   28991/tcp
malcolm-pipeline-filebeat-1            ghcr.io/idaholab/malcolm/filebeat-oss:{{ site.malcolm.version }}             "/usr/bin/tini -- /u…"   filebeat            8 minutes ago   Up 8 minutes (healthy)
malcolm-pipeline-filescan-1            ghcr.io/idaholab/malcolm/filescan:{{ site.malcolm.version }}                 "/usr/bin/tini -- /u…"   filescan            8 minutes ago   Up 8 minutes (healthy)   8001/tcp, 8006/tcp
malcolm-pipeline-freq-1                ghcr.io/idaholab/malcolm/freq:{{ site.malcolm.version }}                     "/usr/bin/tini -- /u…"   freq                8 minutes ago   Up 8 minutes (healthy)   10004/tcp
malcolm-pipeline-htadmin-1             ghcr.io/idaholab/malcolm/htadmin:{{ site.malcolm.version }}                  "/usr/bin/tini -- /u…"   htadmin             8 minutes ago   Up 8 minutes (healthy)   80/tcp
malcolm-pipeline-keycloak-1            ghcr.io/idaholab/malcolm/keycloak:{{ site.malcolm.version }}                 "/usr/bin/tini -- /u…"   keycloak            8 minutes ago   Up 8 minutes (healthy)   8080/tcp, 8443/tcp, 9000/tcp
malcolm-pipeline-logstash-1            ghcr.io/idaholab/malcolm/logstash-oss:{{ site.malcolm.version }}             "/usr/bin/tini -- /u…"   logstash            8 minutes ago   Up 8 minutes (healthy)   5044/tcp, 9001/tcp, 9600/tcp
malcolm-pipeline-netbox-1              ghcr.io/idaholab/malcolm/netbox:{{ site.malcolm.version }}                   "/usr/bin/tini -- /u…"   netbox              8 minutes ago   Up 8 minutes (healthy)   9001/tcp
malcolm-pipeline-nginx-proxy-1         ghcr.io/idaholab/malcolm/nginx-proxy:{{ site.malcolm.version }}              "/sbin/tini -- /usr/…"   nginx-proxy         8 minutes ago   Up 8 minutes (healthy)
malcolm-pipeline-opensearch-1          ghcr.io/idaholab/malcolm/opensearch:{{ site.malcolm.version }}               "/usr/bin/tini -- /u…"   opensearch          8 minutes ago   Up 8 minutes (healthy)   9200/tcp, 9300/tcp, 9600/tcp, 9650/tcp
malcolm-pipeline-pcap-capture-1        ghcr.io/idaholab/malcolm/pcap-capture:{{ site.malcolm.version }}             "/usr/bin/tini -- /u…"   pcap-capture        8 minutes ago   Up 8 minutes (healthy)
malcolm-pipeline-pcap-monitor-1        ghcr.io/idaholab/malcolm/pcap-monitor:{{ site.malcolm.version }}             "/usr/bin/tini -- /u…"   pcap-monitor        8 minutes ago   Up 8 minutes (healthy)   30441/tcp
malcolm-pipeline-postgres-1            ghcr.io/idaholab/malcolm/postgresql:{{ site.malcolm.version }}               "/sbin/tini -- /usr/…"   postgres            8 minutes ago   Up 8 minutes (healthy)   5432/tcp
malcolm-pipeline-valkey-1              ghcr.io/idaholab/malcolm/valkey:{{ site.malcolm.version }}                   "/sbin/tini -- /usr/…"   valkey              8 minutes ago   Up 8 minutes (healthy)   6379/tcp
malcolm-pipeline-valkey-cache-1        ghcr.io/idaholab/malcolm/valkey:{{ site.malcolm.version }}                   "/sbin/tini -- /usr/…"   valkey-cache        8 minutes ago   Up 8 minutes (healthy)   6379/tcp
malcolm-pipeline-strelka-backend-1     ghcr.io/idaholab/malcolm/strelka-backend:{{ site.malcolm.version }}          "/usr/bin/tini -- /u…"   strelka-backend     8 minutes ago   Up 8 minutes (healthy)
malcolm-pipeline-strelka-frontend-1    ghcr.io/idaholab/malcolm/strelka-frontend:{{ site.malcolm.version }}         "/sbin/tini -- /usr/…"   strelka-frontend    8 minutes ago   Up 8 minutes (healthy)   57314/tcp
malcolm-pipeline-strelka-manager-1     ghcr.io/idaholab/malcolm/strelka-manager:{{ site.malcolm.version }}          "/sbin/tini -- /usr/…"   strelka-manager     8 minutes ago   Up 8 minutes (healthy)
malcolm-pipeline-suricata-1            ghcr.io/idaholab/malcolm/suricata:{{ site.malcolm.version }}                 "/usr/bin/tini -- /u…"   suricata            8 minutes ago   Up 8 minutes (healthy)
malcolm-pipeline-suricata-live-1       ghcr.io/idaholab/malcolm/suricata:{{ site.malcolm.version }}                 "/usr/bin/tini -- /u…"   suricata-live       8 minutes ago   Up 8 minutes (healthy)
malcolm-pipeline-upload-1              ghcr.io/idaholab/malcolm/file-upload:{{ site.malcolm.version }}              "/usr/bin/tini -- /u…"   upload              8 minutes ago   Up 8 minutes (healthy)   22/tcp, 80/tcp
malcolm-pipeline-zeek-1                ghcr.io/idaholab/malcolm/zeek:{{ site.malcolm.version }}                     "/usr/bin/tini -- /u…"   zeek                8 minutes ago   Up 8 minutes (healthy)
malcolm-pipeline-zeek-live-1           ghcr.io/idaholab/malcolm/zeek:{{ site.malcolm.version }}                     "/usr/bin/tini -- /u…"   zeek-live           8 minutes ago   Up 8 minutes (healthy)
```

* Connect to Malcolm's [web interface](quickstart.md#UserInterfaceURLs)
    - Navigate a web browser to the IP address of the instance using HTTPS
    - Log in with the credentials specified when setting up authentication
    - See the Malcolm [Learning Tree](https://github.com/cisagov/Malcolm/wiki/Learning) and [documentation](README.md) for next steps.

## <a name="AWSEKSAuto"></a>Deploying Malcolm on Amazon Elastic Kubernetes Service (EKS) in Auto Mode

This section outlines the process of setting up a Malcolm cluster on [Amazon Elastic Kubernetes Service (EKS)](https://aws.amazon.com/eks/) using [Amazon Web Services (AWS)](https://aws.amazon.com/) with [EKS auto mode](https://aws.amazon.com/eks/auto-mode/) and the [Malcolm Helm chart](kubernetes.md#Kubernetes).

These instructions assume good working knowledge of AWS, EKS and Helm. Good documentation resources can be found in the [AWS documentation](https://docs.aws.amazon.com/index.html), the [EKS documentation](https://docs.aws.amazon.com/eks/latest/userguide/what-is-eks.html), the [EKS Workshop](https://www.eksworkshop.com/) and the [Malcolm-Helm documentation](https://github.com/idaholab/Malcolm-Helm#readme).

### <a name="AWSEKSAutoInfrastructure"></a>Infrastructure Setup

* Install the `aws`, `eksctl`, `kubectl` and `helm` [prerequisites](#AWSPrereqInstall)

* Create IAM policy for [AWS load balancer](https://github.com/kubernetes-sigs/aws-load-balancer-controller) (only needs to be done once per account)

```bash
$ aws iam create-policy \
  --policy-name AmazonAWS_Load_Balancer_Controller_Policy \
  --policy-document "$(curl -fsSL 'https://raw.githubusercontent.com/kubernetes-sigs/aws-load-balancer-controller/main/docs/install/iam_policy.json')"
```

* Create a [file](https://eksctl.io/usage/creating-and-managing-clusters/#using-config-files) called `cluster.yaml` (customizing as needed), then [create the cluster](https://eksctl.io/usage/creating-and-managing-clusters/) using `eksctl`

```bash
$ cat <<EOT > cluster.yaml
apiVersion: eksctl.io/v1alpha5
kind: ClusterConfig
metadata:
  name: malcolm-cluster
  region: us-east-1

# Enable EKS Auto Mode
autoModeConfig:
  enabled: true

# Configure IAM OIDC provider and service accounts for EFS CSI Driver and AWS Load Balancer Controller
iam:
  withOIDC: true
  serviceAccounts:
  - metadata:
      name: efs-csi-controller-sa
      namespace: kube-system
    wellKnownPolicies:
      efsCSIController: true
  - metadata:
      name: aws-load-balancer-controller
      namespace: kube-system
    attachPolicyARNs:
      - arn:aws:iam::$(aws sts get-caller-identity --query Account --output text):policy/AmazonAWS_Load_Balancer_Controller_Policy

# Include the EFS CSI Driver as an addon
addons:
  - name: aws-efs-csi-driver
    version: latest
    resolveConflicts: preserve
EOT

$ eksctl create cluster -f cluster.yaml
```

* Create namespace

```bash
$ kubectl create namespace malcolm
```

* Create [EFS file system](https://docs.aws.amazon.com/efs/latest/ug/whatisefs.html)

```bash
$ aws efs create-file-system \
    --creation-token malcolm-efs \
    --encrypted \
    --region us-east-1 \
    --tags "Key=Name,Value=malcolm-efs" \
    --performance-mode generalPurpose \
    --throughput-mode bursting

$ EFS_ID=$(aws efs describe-file-systems --creation-token malcolm-efs \
    --query 'FileSystems[0].FileSystemId' --output text)

$ echo $EFS_ID
```

* Get [VPC](https://docs.aws.amazon.com/vpc/latest/userguide/what-is-amazon-vpc.html) ID

```bash
$ VPC_ID=$(aws eks describe-cluster --name malcolm-cluster \
        --query "cluster.resourcesVpcConfig.vpcId" --output text)

$ echo $VPC_ID
```

* Install [AWS Load Balancer Controller](https://docs.aws.amazon.com/eks/latest/userguide/aws-load-balancer-controller.html) via Helm

```bash
$ helm repo add eks https://aws.github.io/eks-charts

$ helm repo update

$ helm install aws-load-balancer-controller eks/aws-load-balancer-controller \
  -n kube-system \
  --set clusterName=malcolm-cluster \
  --set serviceAccount.create=false \
  --set serviceAccount.name=aws-load-balancer-controller \
  --set region=us-east-1 \
  --set vpcId=$VPC_ID
```

* Create [Security Group](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html) for EFS

```bash
$ aws ec2 create-security-group \
    --group-name malcolm-efs-sg \
    --description "Security group for Malcolm EFS" \
    --vpc-id $VPC_ID

$ EFS_SG_ID=$(aws ec2 describe-security-groups \
    --filters "Name=group-name,Values=malcolm-efs-sg" "Name=vpc-id,Values=$VPC_ID" \
    --query 'SecurityGroups[0].GroupId' --output text)

$ echo $EFS_SG_ID
```

* Add NFS [inbound rule](https://docs.aws.amazon.com/quicksight/latest/user/vpc-security-groups.html) to Security Group

```bash
$ for SG in $(kubectl get nodes \
                -o jsonpath='{range .items[*]}{.status.addresses[?(@.type=="InternalIP")].address}{"\n"}{end}' | \
                xargs -I{} aws ec2 describe-instances \
                             --filters "Name=private-ip-address,Values={}" \
                             --query "Reservations[*].Instances[*].NetworkInterfaces[*].Groups[*].GroupId" \
                             --output text | tr '\t' '\n' | sort -u); do \
    aws ec2 authorize-security-group-ingress \
        --group-id "$EFS_SG_ID" \
        --protocol tcp \
        --port 2049 \
        --source-group "$SG"; \
done
```

* Create [EFS mount targets](https://docs.aws.amazon.com/efs/latest/ug/accessing-fs.html) for subnets

```bash
$ PRIVATE_SUBNET_IDS=$(aws ec2 describe-subnets \
    --filters "Name=vpc-id,Values=$VPC_ID" "Name=tag:aws:cloudformation:logical-id,Values=SubnetPrivate*" \
    --query 'Subnets[*].SubnetId' --output text)

$ echo $PRIVATE_SUBNET_IDS

$ for subnet in $PRIVATE_SUBNET_IDS; do \
    aws efs create-mount-target \
        --file-system-id $EFS_ID \
        --subnet-id $subnet \
        --security-groups $EFS_SG_ID; \
done
```

* Create a [StorageClass](https://kubernetes.io/docs/concepts/storage/storage-classes/) for [dynamic provisioning](https://github.com/kubernetes-sigs/aws-efs-csi-driver/blob/master/examples/kubernetes/dynamic_provisioning/README.md) on the EFS file system. The EFS CSI driver creates an [access point](https://docs.aws.amazon.com/efs/latest/ug/efs-access-points.html) for each PersistentVolumeClaim the Malcolm Helm chart creates, owned by the UID/GID Malcolm's containers run as (`1000` unless `process_env.puid`/`process_env.pgid` are changed in `values.yaml`).

```bash
$ cat <<EOT | kubectl apply -f -
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: efs-sc
provisioner: efs.csi.aws.com
parameters:
  provisioningMode: efs-ap
  fileSystemId: $EFS_ID
  directoryPerms: "770"
  uid: "1000"
  gid: "1000"
  basePath: "/malcolm"
EOT
```

### <a name="AWSEKSAutoMalcolmSetup"></a>Malcolm Setup

* Add the [Malcolm Helm repository](https://github.com/idaholab/Malcolm-Helm) and save the chart's default values to a file

```bash
$ helm repo add malcolm \
    https://raw.githubusercontent.com/idaholab/Malcolm-Helm/refs/heads/helm-repo/

$ helm repo update

$ helm show values malcolm/malcolm > values.yaml
```

* Edit `values.yaml`. The comments in that file describe each setting, and [**Configuration**](kubernetes.md#KubernetesConfig) highlights the most important ones. For EKS, at least set:
    * `storage_class_name: efs-sc`, so Malcolm's PersistentVolumeClaims use the StorageClass created above. Adjust the claim sizes under `storage.production` (or `storage.development`) as needed.
    * `is_production: true` to use the `production` resource settings, or tune the `development` ones to fit the [instance sizes](#AWSInstanceSizing) you intend to pay for.
    * `pcap_capture_env.pcap_iface` and the `cnaps.io/*-capture` node labels, if Malcolm will capture traffic in the cluster (for example, from [VPC traffic mirroring](https://docs.aws.amazon.com/vpc/latest/mirroring/what-is-traffic-mirroring.html)). Otherwise, PCAP can be [uploaded](upload.md#Upload) or logs forwarded from [Hedgehog Linux](hedgehog.md) sensors.

* Label the nodes that will run Malcolm's server components (see [Label requirements](https://github.com/idaholab/Malcolm-Helm#label-requirements)). The number of nodes with this label also determines the number of Logstash replicas.

```bash
$ kubectl label nodes <node-name> cnaps.io/node-type=Tier-1
```

* Create a Secret holding the [administrator credentials](authsetup.md#AuthBasicAccountManagement) for Malcolm's web interface (here `analyst` and `SuperSecretPassword` are placeholders)

```bash
$ kubectl create secret generic -n malcolm malcolm-auth \
    --from-literal=username="analyst" \
    --from-literal=openssl_password="$(openssl passwd -1 'SuperSecretPassword' | tr -d '\n' | base64 | tr -d '\n')" \
    --from-literal=htpass_cred="$(htpasswd -bnB 'analyst' 'SuperSecretPassword' | head -n1)"
```

* Note that the Malcolm Helm chart doesn't yet set CPU or memory [requests and limits](https://kubernetes.io/docs/concepts/configuration/manage-resources-containers/#requests-and-limits) for its containers. EKS Auto Mode sizes the nodes it launches from pod requests, so without them it may place Malcolm's pods on nodes that are too small for OpenSearch and Logstash. Check where the pods land after installing (see [**Monitor Deployment**](#AWSEKSAutoMonitor)), and see **Amazon EKS Auto Mode** under [**Amazon EKS pricing**](https://aws.amazon.com/eks/pricing/) for how node sizes translate to cost.

### <a name="AWSEKSAutoMalcolmAccess"></a>Run and Access Malcolm

Malcolm's web interface is exposed through an [AWS Application Load Balancer (ALB)](https://github.com/kubernetes-sigs/aws-load-balancer-controller) created from the chart's `ingress` values. The ALB terminates HTTPS with a certificate from AWS Certificate Manager, which requires a domain name owned by the user (e.g., `malcolm.example.org`) that will point to Malcolm.

* [Request a certificate](https://docs.aws.amazon.com/cli/latest/reference/acm/request-certificate.html) and get its ARN (here `malcolm.example.org` is a placeholder that should be replaced with the domain name which will point to the Malcolm instance)

```bash
$ aws acm request-certificate \
  --domain-name malcolm.example.org \
  --validation-method DNS \
  --region us-east-1

$ CERT_ARN=$(aws acm list-certificates \
    --region us-east-1 \
    --query "CertificateSummaryList[?DomainName=='malcolm.example.org'].CertificateArn" \
    --output text)

$ echo $CERT_ARN
```

* Get the DNS [validation record](https://docs.aws.amazon.com/cli/latest/reference/acm/describe-certificate.html) from ACM

```bash
$ VALIDATION_RECORD=$(aws acm describe-certificate \
  --certificate-arn "$CERT_ARN" \
  --region us-east-1 \
  --query "Certificate.DomainValidationOptions[0].ResourceRecord" \
  --output json)

$ echo $VALIDATION_RECORD
```

* Using the dashboard or other tools provided by your domain name provider (i.e., the issuer of `malcolm.example.org` in this example), create a [DNS record of type `CNAME`](https://docs.aws.amazon.com/acm/latest/userguide/dns-validation.html) with the host set to the subdomain part of `Name` (e.g., `_0954b44630d36d77d12d12ed6c03c1e4.aws` if `Name` was `_0954b44630d36d77d12d12ed6c03c1e4.aws.malcolm.example.org.`) and the value/target set to `Value` (normally including the trailing dot; however, if your domain name provider gives an error it may be attempted without the trailing dot) of `$VALIDATION_RECORD`. Wait five to ten minutes for DNS to propagate.

* Periodically check the status of the certificate until it has changed from `PENDING_VALIDATION` to `ISSUED`.

```bash
$ aws acm describe-certificate \
  --certificate-arn "$CERT_ARN" \
  --region us-east-1 \
  --query "Certificate.Status"
```

* Create a values file with the ingress settings for the ALB. The chart's `nginx-proxy` Service listens for plain HTTP on port 80 (TLS is terminated by the load balancer) and answers health checks on port 8443.

```bash
$ cat <<EOT > values-eks-ingress.yaml
ingress:
  enabled: true
  className: alb
  additionalAnnotations:
    alb.ingress.kubernetes.io/scheme: "internet-facing"
    alb.ingress.kubernetes.io/target-type: "ip"
    alb.ingress.kubernetes.io/ip-address-type: "ipv4"
    alb.ingress.kubernetes.io/listen-ports: '[{"HTTPS": 443}]'
    alb.ingress.kubernetes.io/certificate-arn: "$CERT_ARN"
    alb.ingress.kubernetes.io/ssl-policy: "ELBSecurityPolicy-TLS13-1-2-2021-06"
    alb.ingress.kubernetes.io/backend-protocol: "HTTP"
    alb.ingress.kubernetes.io/healthcheck-protocol: "HTTP"
    alb.ingress.kubernetes.io/healthcheck-port: "8443"
    alb.ingress.kubernetes.io/healthcheck-path: "/"
  specRules:
    rules:
      - host: malcolm.example.org
        http:
          paths:
            - path: /
              pathType: Prefix
              backend:
                service:
                  name: nginx-proxy
                  port:
                    number: 80
EOT
```

* Install the Malcolm Helm chart. This creates the resources and starts the pods under the `malcolm` namespace.

```bash
$ helm install malcolm malcolm/malcolm \
    --namespace malcolm \
    --values ./values.yaml \
    --values ./values-eks-ingress.yaml \
    --set auth.existingSecret=malcolm-auth
```

* Get the hostname of the ALB once it has been provisioned

```bash
$ HTTPS_HOSTNAME=$(kubectl get ingress alb-ingress -n malcolm -o jsonpath='{.status.loadBalancer.ingress[0].hostname}')

$ echo $HTTPS_HOSTNAME
```

* Using the dashboard or other tools provided by your domain name provider, create a [DNS record of type `CNAME`](https://docs.aws.amazon.com/acm/latest/userguide/dns-validation.html) with the host set to your subdomain (e.g., `malcolm` if the domain is `malcolm.example.org`) and the value/target set to the value of `$HTTPS_HOSTNAME`. Wait five to ten minutes for DNS to propagate.

* Open a [web browser](quickstart.md#UserInterfaceURLs) to connect to the Malcolm cluster (e.g., `https://malcolm.example.org`)

* **Optional:** to accept logs forwarded from remote [Hedgehog Linux](hedgehog.md) sensors or other [Beats or TCP JSON sources](third-party-logs.md), expose the Logstash (TCP 5044) and Filebeat TCP JSON (TCP 5045) listeners through [Network Load Balancers](https://kubernetes-sigs.github.io/aws-load-balancer-controller/latest/guide/service/nlb/). The chart's own Services for these are `ClusterIP`, so create additional Services that select the chart's pods. Restrict access to these load balancers (e.g., with the `service.beta.kubernetes.io/load-balancer-source-ranges` annotation) to the addresses of your sensors, as the chart doesn't yet configure TLS for the Logstash Beats input.

```bash
$ cat <<EOT | kubectl apply -f -
apiVersion: v1
kind: Service
metadata:
  name: malcolm-nlb-logstash
  namespace: malcolm
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-type: "external"
    service.beta.kubernetes.io/aws-load-balancer-scheme: "internet-facing"
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: "ip"
    service.beta.kubernetes.io/load-balancer-source-ranges: "203.0.113.0/24"
spec:
  type: LoadBalancer
  selector:
    name: logstash-deployment
  ports:
    - port: 5044
      targetPort: 5044
      protocol: TCP
---
apiVersion: v1
kind: Service
metadata:
  name: malcolm-nlb-tcp-json
  namespace: malcolm
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-type: "external"
    service.beta.kubernetes.io/aws-load-balancer-scheme: "internet-facing"
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: "ip"
    service.beta.kubernetes.io/load-balancer-source-ranges: "203.0.113.0/24"
spec:
  type: LoadBalancer
  selector:
    name: filebeat-offline-deployment
  ports:
    - port: 5045
      targetPort: 5045
      protocol: TCP
EOT

$ LOGSTASH_HOSTNAME=$(kubectl get service malcolm-nlb-logstash -n malcolm -o jsonpath='{.status.loadBalancer.ingress[*].hostname}')
$ FILEBEAT_HOSTNAME=$(kubectl get service malcolm-nlb-tcp-json -n malcolm -o jsonpath='{.status.loadBalancer.ingress[*].hostname}')

$ echo $LOGSTASH_HOSTNAME
$ echo $FILEBEAT_HOSTNAME
```

* If you created the forwarder load balancers, create `CNAME` records for `$LOGSTASH_HOSTNAME` and `$FILEBEAT_HOSTNAME` as well (e.g., `logstash.malcolm.example.org` and `filebeat.malcolm.example.org`, respectively).

### <a name="AWSEKSAutoMonitor"></a>Monitor Deployment

* Check [pods](https://kubernetes.io/docs/tutorials/kubernetes-basics/explore/explore-intro/) and the nodes they were scheduled on

```bash
$ kubectl get pods -n malcolm -o wide
NAME                                           READY   STATUS    RESTARTS   AGE
api-deployment-ccd48474-9gnwl                  1/1     Running   0          36m
arkime-deployment-7f5dc4fcd8-t24vn             1/1     Running   0          36m
dashboards-deployment-6f9c4c6d7d-t9lpn         1/1     Running   0          36m
dashboards-helper-deployment-7bc86896c-nxbvp   1/1     Running   0          36m
filebeat-offline-deployment-68b9d6dd5f-ghjm8   1/1     Running   0          36m
filescan-deployment-8cf9c7595-kh8xw            1/1     Running   0          36m
freq-deployment-7d8dd4d88b-jdkkv               1/1     Running   0          36m
htadmin-deployment-55d89f4967-f46l7            1/1     Running   0          36m
logstash-deployment-6479dbd4c9-bmvrq           1/1     Running   0          36m
netbox-deployment-58d7b6bf9f-dtpd6             1/1     Running   0          36m
nginx-proxy-deployment-77c9cfc9cc-7wjt4        1/1     Running   0          36m
opensearch-0                                   1/1     Running   0          36m
pcap-monitor-deployment-5ddffb999f-g5wsx       1/1     Running   0          36m
postgres-statefulset-0                         1/1     Running   0          36m
…
```

* Check that the PersistentVolumeClaims are bound

```bash
$ kubectl get pvc -n malcolm
```

* [Check](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/) all resources

```bash
$ kubectl get all -n malcolm
```

* Watch pod [logs](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_logs/)

```bash
$ kubectl logs --follow=true -n malcolm --all-containers <pod>
```

* Get all [events](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_events/) in the namespace for more detailed information and debugging

```bash
$ kubectl get events -n malcolm --sort-by='.metadata.creationTimestamp'
```

### <a name="AWSEKSAutoCleanup"></a>Cleanup

* Uninstall the Malcolm Helm chart and delete its PersistentVolumeClaims. With the StorageClass above, deleting a claim also deletes its EFS access point and the data in it.

```bash
$ helm uninstall malcolm -n malcolm

$ kubectl delete pvc --all -n malcolm
```

* Cleanup script

```bash
# Delete remaining resources in the namespace (e.g., forwarder load balancer Services)
kubectl delete namespace malcolm

# Cleanup EFS
# Find the EFS ID, mount Targets and SecurityGroup ID
EFS_ID=$(aws efs describe-file-systems --creation-token malcolm-efs \
    --query 'FileSystems[0].FileSystemId' --output text)
MOUNT_TARGETS=$(aws efs describe-mount-targets --file-system-id $EFS_ID \
    --query 'MountTargets[*].MountTargetId' --output json)
SG_ID=$(aws efs describe-mount-target-security-groups --mount-target-id $(echo $MOUNT_TARGETS | jq -r '.[0]') \
    --query 'SecurityGroups[0]' --output text)

# Delete all mount targets
for MT_ID in $(echo $MOUNT_TARGETS | jq -r '.[]'); do
  echo "Deleting mount target: $MT_ID"
  aws efs delete-mount-target --mount-target-id $MT_ID
done

echo "Waiting 30 seconds for mount targets to be deleted..."
sleep 30
aws efs describe-file-systems --file-system-id $EFS_ID \
    --query 'FileSystems[0].NumberOfMountTargets' --output text

# Delete the security group
echo "Deleting security group: $SG_ID"
aws ec2 delete-security-group --group-id $SG_ID

# Delete EFS
echo "Deleting file system: $EFS_ID"
aws efs delete-file-system --file-system-id $EFS_ID

echo "Cleanup complete!"

#Cleanup EKS Cluster
eksctl delete cluster -f cluster.yaml
```

## <a name="AWSAMI"></a> Generating a Malcolm Amazon Machine Image (AMI)

This section outlines the process of using [packer](https://www.packer.io/)'s [Amazon AMI Builder](https://developer.hashicorp.com/packer/plugins/builders/amazon) to create an [EBS-backed](https://developer.hashicorp.com/packer/plugins/builders/amazon/ebs) Malcolm [AMI](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/AMIs.html) for either the x86-64 or arm64 CPU architecture. This section assumes good working knowledge of [Amazon Web Services (AWS)](https://docs.aws.amazon.com/index.html).

The files referenced in this section can be found in [scripts/third-party-environments/aws/ami]({{ site.github.repository_url }}/blob/{{ site.github.build_revision }}/scripts/third-party-environments/aws/ami).

* Copy `packer_vars.json.example` to `packer_vars.json`

```bash
$ cp ./packer_vars.json.example ./packer_vars.json
```

* Edit `packer_vars.json`
    * Set `vpc_region`, `instance_arch`, and other variables as needed
* Validate the `packer` configuration

```bash
$ packer validate packer_build.json
The configuration is valid.
```

* Launch `packer` to build the AMI, providing `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` as environment variables:

```bash
$ AWS_ACCESS_KEY_ID=YOUR_AWS_ACCESS_KEY \
    AWS_SECRET_ACCESS_KEY=YOUR_AWS_SECRET_KEY \
    packer build -var-file=packer_vars.json packer_build.json

amazon-ebs: output will be in this color.

==> amazon-ebs: Prevalidating any provided VPC information
==> amazon-ebs: Prevalidating AMI Name: malcolm-v{{ site.malcolm.version }}-x86_64-2024-10-10T15-41-32Z
    amazon-ebs: Found Image ID: ami-xxxxxxxxxxxxxxxxx

...

==> amazon-ebs: Waiting for AMI to become ready...
==> amazon-ebs: Skipping Enable AMI deprecation...
==> amazon-ebs: Adding tags to AMI (ami-xxxxxxxxxxxxxxxxx)...
==> amazon-ebs: Tagging snapshot: snap-xxxxxxxxxxxxxxxxx
==> amazon-ebs: Creating AMI tags
    amazon-ebs: Adding tag: "Malcolm": "idaholab/Malcolm/v{{ site.malcolm.version }}"
    amazon-ebs: Adding tag: "source_ami_name": "al2023-ami-ecs-hvm-2023.0.20241003-kernel-6.1-x86_64"
==> amazon-ebs: Creating snapshot tags
==> amazon-ebs: Terminating the source AWS instance...
==> amazon-ebs: Cleaning up any extra volumes...
==> amazon-ebs: No volumes to clean up, skipping
==> amazon-ebs: Deleting temporary keypair...
Build 'amazon-ebs' finished after 19 minutes 57 seconds.

==> Wait completed after 19 minutes 57 seconds

==> Builds finished. The artifacts of successful builds are:
--> amazon-ebs: AMIs were created:
us-east-1: ami-xxxxxxxxxxxxxxxxx
```

* Use [`aws`](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/finding-an-ami.html) (or the Amazon EC2 console) to verify that the new AMI exists and note the ID of the image to launch if you wish to continue on to the next section.

```bash
$ aws ec2 describe-images \
    --owners self \
    --filters "Name=root-device-type,Values=ebs" \
    --filters "Name=name,Values=malcolm-*" \
    --query "Images[*].[Name,ImageId,CreationDate]" \
    --output text | sort

malcolm-v25.03.1-arm64-2025-03-31T18-28-00Z     ami-xxxxxxxxxxxxxxxxx   2025-03-31T18:33:12.000Z
malcolm-v25.03.1-x86_64-2025-03-31T18-13-34Z    ami-xxxxxxxxxxxxxxxxx   2025-03-31T18:19:17.000Z
```

### <a name="AWSAMILaunch"></a> Launching an EC2 instance from the Malcolm AMI

* Create a [key pair for the EC2 instance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-key-pairs.html)

```bash
$ aws ec2 create-key-pair \
    --key-name malcolm-key \
    --query "KeyMaterial" \
    --output text > ./malcolm-key.pem

$ chmod 600 ./malcolm-key.pem
```

* Create a [security group for the EC2 instance](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-security-groups.html)

```bash
$ aws ec2 create-security-group \
    --group-name malcolm-sg \
    --description "Malcolm SG"
```

* Set inbound [security group rules](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html)
    - These rules will allow SSH and HTTPS access from the address(es) specified
    - Replace `#.#.#.#` with the public IP address(es) (i.e., addresses which will be allowed to connect to the Malcolm instance via SSH and HTTPS) in the following commands

```bash
$ PUBLIC_IP=#.#.#.#

$ for PORT in 22 443; do \
    aws ec2 authorize-security-group-ingress \
        --group-name malcolm-sg \
        --protocol tcp \
        --port $PORT \
        --cidr $PUBLIC_IP/32; \
done
```

* Launch selected AMI
    - Replace `INSTANCE_TYPE` with the desired instance type in the following command
        + See [EC2 Instance Types](#AWSInstanceSizing) for suggestions
    - Replace `AMI_ID` with the AMI ID from above in the following command
    - The size of the storage volume will vary depending on the amount of data users plan to process and retain in Malcolm. The example here uses 100 GiB; users should adjust as needed for their specific use case.

```bash
$ aws ec2 run-instances \
    --image-id AMI_ID \
    --instance-type INSTANCE_TYPE \
    --key-name malcolm-key \
    --security-group-ids malcolm-sg \
    --block-device-mappings "[{\"DeviceName\":\"/dev/sda1\",\"Ebs\":{\"VolumeSize\":100,\"VolumeType\":\"gp3\"}}]" \
    --count 1 \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=Malcolm}]"
```

* Get [instance details](https://docs.aws.amazon.com/cli/latest/reference/ec2/describe-instances.html) and check its status

```bash
$ aws ec2 describe-instances \
    --filters "Name=tag:Name,Values=Malcolm" \
    --query "Reservations[].Instances[].{ID:InstanceId,IP:PublicIpAddress,State:State.Name}" \
    --output table
```

* Connect via [Session Manager](https://docs.aws.amazon.com/systems-manager/latest/userguide/session-manager.html) or via SSH using the key pair created above.

```bash
$ INSTANCE_IP=$(aws ec2 describe-instances \
                  --filters "Name=tag:Name,Values=Malcolm" \
                  --query "Reservations[].Instances[].PublicIpAddress" \
                  --output text)

$ ssh -o IdentitiesOnly=yes -i ./malcolm-key.pem ec2-user@$INSTANCE_IP
```

* Upon connection, Malcolm will automatically prompt the user to complete [configuration](malcolm-config.md#ConfigAndTuning) and set up [authentication](authsetup.md#AuthSetup).
    - Users should answer the remaining [configuration questions](malcolm-hedgehog-e2e-iso-install.md#MalcolmConfig) as they apply to their use case.
    - [This example](malcolm-hedgehog-e2e-iso-install.md#MalcolmAuthSetup) can guide users through the authentication setup prompts.

* Start Malcolm
    - Running `~/Malcolm/scripts/start` will [start Malcolm](running.md#Starting).
    - Malcolm takes a few minutes to start. During this time users may see text scroll past from the containers' logs that look like error messages. This is normal while Malcolm's services synchronize among themselves.
    - Once Malcolm is running, the start script will output **Started Malcolm** and return to the command prompt.

* Check Malcolm's status
    - Running `./scripts/status` in the Malcolm installation directory will display the status of Malcolm's services.

* Connect to Malcolm's [web interface](quickstart.md#UserInterfaceURLs)
    - Navigate a web browser to the IP address of the instance using HTTPS
    - Log in with the credentials specified when setting up authentication
    - See the Malcolm [Learning Tree](https://github.com/cisagov/Malcolm/wiki/Learning) and [documentation](README.md) for next steps.

### <a name="AWSAMIMFA"></a> Using MFA

Users with [AWS MFA requirements](https://docs.aws.amazon.com/console/iam/self-mfa) may receive an `UnauthorizedOperation` error when performing the steps outlined above. If this is the case, the following workaround may allow the build to execute (thanks to [this GitHub comment](https://github.com/hashicorp/packer-plugin-amazon/issues/441#issuecomment-1880073476)):

1. Remove the `access_key` and `secret_key` lines from the `builders` section of `packer_build.json` (right below `"type": "amazon-ebs"`)
2. Run `aws ec2 describe-instances --profile=xxxxxxxx` (replacing `xxxxxxxx` with the credential profile name) to cause `aws` to authenticate (prompting for the MFA code) and cache the credentials
3. At the bash command line, run: `eval "$(aws configure export-credentials --profile xxxxxxxx --format env)"` to load the current AWS credentials into environment variables in the current session
4. Run the `packer build` command as described above

## <a name="AWSAttribution"></a> Attribution

Amazon Web Services, AWS, the Powered by AWS logo, Amazon Elastic Kubernetes Service (EKS), and Amazon Machine Image (AMI) are trademarks of Amazon.com, Inc. or its affiliates. The information about providers and services contained in this document is for instructional purposes and does not constitute endorsement or recommendation.
