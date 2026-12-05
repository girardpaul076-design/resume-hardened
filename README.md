# Resume Hardened

A serverless cloud resume and security monitoring project deployed on AWS.

## Architecture

- Static resume hosted by AWS Amplify
- Static SIEM dashboard hosted separately with AWS Amplify
- API Gateway HTTP API
- AWS Lambda telemetry function
- DynamoDB visitor counter and threat event tables
- CloudWatch logging
- GitHub Actions deployment workflow

## Deployment

The Lambda and infrastructure stack are deployed from `backend/template.yaml`.
Configure these GitHub Actions repository secrets before deployment:

- `AWS_DEPLOY_ROLE_ARN` - IAM role with deployment trust configured for this GitHub repository
- `IP_HASH_SALT` - at least 16 characters
- `RESUME_ORIGIN` - exact HTTPS origin of the resume Amplify app
- `SIEM_ORIGIN` - exact HTTPS origin of the SIEM Amplify app

For `AWS_DEPLOY_ROLE_ARN`, create a GitHub OIDC IAM role whose trust policy
allows this repository and attach only the permissions needed for SAM package,
CloudFormation deploy, S3 artifacts, IAM role passing, Lambda, DynamoDB, API
Gateway, and CloudWatch operations.

The deployment workflow creates the artifacts S3 bucket, packages the SAM
template, and deploys the `security-monitor-v3` stack. After deployment, copy
the `ApiURL` stack output into `resume/script.js` and `dashboard/app.js`.

Set `SIEM_DASHBOARD_URL` in `resume/script.js` to the deployed dashboard origin.
