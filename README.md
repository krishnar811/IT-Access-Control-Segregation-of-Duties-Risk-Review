# IT-Access-Control-Segregation-of-Duties-Risk-Review

This project simulates an enterprise-level User Access Review and Segregation-of-Duties (SoD) risk assessment.

The objective is to analyze employee accounts, role assignments, permissions, login activity, and approval records to identify high-risk access-control exceptions such as:

Dormant but active accounts
Terminated employees with active access
Conflicting access rights
Excessive administrator privileges
Missing access approvals
Self-approved access requests
Temporary access without expiry dates
Shared and generic user accounts

The project demonstrates how internal audit, risk, compliance, and access-governance teams can automate access-control testing using SQL, PySpark, Python, and Power BI.

Business Problem

Organizations assign employees access to multiple systems based on their job responsibilities. Over time, users may accumulate unnecessary, conflicting, or outdated permissions.

These access issues can create risks such as:

Unauthorized transactions
Fraudulent payments
Privilege misuse
Financial reporting manipulation
Unauthorized changes to user access
Access retained after employee termination
Failure to comply with internal policies and regulatory requirements

A structured access-review process is therefore required to identify exceptions, assess their severity, and recommend remediation.

Project Objectives

The project aims to:

Build a realistic user-access dataset.
Map users to roles and permissions.
Define Segregation-of-Duties conflict rules.
Detect access-control exceptions using SQL and PySpark.
Calculate user-level risk scores.
Classify exceptions by severity.
Create Power BI-ready output tables.
Design an access-risk dashboard.
Document findings and remediation recommendations.
Technology Stack
Technology	Usage
Python	Synthetic data generation and rule-based validation
PySpark	Large-scale user-access analysis
SQL	Access-control test procedures and exception queries
Databricks	Scalable pipeline execution environment
Power BI	Access-risk dashboard and remediation tracking
CSV	Source datasets and dashboard output tables
GitHub	Project documentation and version control
Dataset Structure

The project contains seven synthetic datasets.

1. users.csv

Contains employee and account-level information.

Column	Description
User_ID	Unique user identifier
Employee_Name	Employee name
Department	Employee department
Job_Level	Employee designation level
Manager_ID	Assigned manager
Employment_Status	Active, terminated, or on leave
Join_Date	Employee joining date
Termination_Date	Employee termination date
Last_Login_Date	Most recent account login
Account_Status	Active or disabled
2. roles.csv

Contains system roles and privilege classifications.

Column	Description
Role_ID	Unique role identifier
Role_Name	Role description
System_Name	Application or system
Privilege_Level	Read-only, standard, elevated, or administrator
Risk_Tier	Low, medium, high, or critical
3. permissions.csv

Contains individual system permissions.

Column	Description
Permission_ID	Unique permission identifier
Permission_Name	Permission description
Business_Process	Related business process
Access_Type	Read, create, approve, or admin
4. role_permission_mapping.csv

Maps each role to its assigned permission.

Column	Description
Role_ID	Role identifier
Permission_ID	Permission identifier
5. user_role_assignments.csv

Contains user-role assignment and approval details.

Column	Description
Assignment_ID	Unique assignment identifier
User_ID	User receiving access
Role_ID	Assigned role
Assigned_Date	Access assignment date
Requested_By	Access requester
Approved_By	Access approver
Access_Type	Permanent or temporary
Access_Expiry_Date	Temporary access expiry date
6. sod_conflict_matrix.csv

Defines conflicting permission combinations.

Column	Description
Conflict_ID	Unique conflict rule
Permission_A	First conflicting permission
Permission_B	Second conflicting permission
Conflict_Description	Description of the conflict
Risk_Severity	High or critical
Risk_Score	Assigned conflict score
7. shared_accounts.csv

Contains generic, shared, and non-personal accounts.

Column	Description
Account_ID	Unique account identifier
Account_Name	Shared or generic account name
Department	Account-owning department
Account_Type	Shared, generic admin, or test
Account_Status	Active or disabled
Account_Owner	Account owner
Risk_Tier	Account risk classification
Key Access-Control Tests
1. Dormant but Active Accounts

Flags accounts that remain active but have not been used for more than 90 days.

SELECT
    User_ID,
    Employee_Name,
    Last_Login_Date,
    Account_Status
FROM users
WHERE Account_Status = 'Active'
  AND Last_Login_Date < CURRENT_DATE - INTERVAL '90 days';
2. Terminated Employees with Active Access

Identifies employees whose employment status is terminated but whose account remains active.

SELECT
    User_ID,
    Employee_Name,
    Termination_Date,
    Account_Status
FROM users
WHERE Employment_Status = 'Terminated'
  AND Account_Status = 'Active';
3. Missing Access Approvals

Flags access assignments without documented approval.

SELECT
    Assignment_ID,
    User_ID,
    Role_ID,
    Assigned_Date
FROM user_role_assignments
WHERE Approved_By IS NULL
   OR Approved_By = '';
4. Self-Approved Access

Identifies access requests where the requester and approver are the same person.

SELECT
    Assignment_ID,
    User_ID,
    Role_ID,
    Requested_By,
    Approved_By
FROM user_role_assignments
WHERE Requested_By = Approved_By;
5. Temporary Access Without Expiry

Flags temporary access assignments without an expiry date.

SELECT
    Assignment_ID,
    User_ID,
    Role_ID,
    Access_Type,
    Access_Expiry_Date
FROM user_role_assignments
WHERE Access_Type = 'Temporary'
  AND (
      Access_Expiry_Date IS NULL
      OR Access_Expiry_Date = ''
  );
6. Excessive Privilege

Identifies junior employees holding administrator-level roles.

SELECT
    u.User_ID,
    u.Employee_Name,
    u.Job_Level,
    r.Role_Name,
    r.Privilege_Level
FROM users u
JOIN user_role_assignments ura
    ON u.User_ID = ura.User_ID
JOIN roles r
    ON ura.Role_ID = r.Role_ID
WHERE u.Job_Level IN ('Intern', 'Associate', 'Analyst')
  AND r.Privilege_Level = 'Administrator';
7. Segregation-of-Duties Conflicts

Detects users holding both permissions defined in an SoD conflict pair.

Examples include:

Permission A	Permission B	Risk
Create Invoice	Approve Invoice	Unauthorized payment
Create Vendor	Approve Vendor	Fraudulent vendor creation
Create Purchase Order	Approve Purchase Order	Procurement manipulation
Post Journal Entry	Approve Journal Entry	Financial reporting manipulation
Modify User Access	Approve User Access	Privilege escalation
Process Payroll	Approve Payroll	Unauthorized payroll processing
PySpark Processing Logic
from pyspark.sql import functions as F

users = spark.read.csv(
    "data/users.csv",
    header=True,
    inferSchema=True
)

roles = spark.read.csv(
    "data/roles.csv",
    header=True,
    inferSchema=True
)

assignments = spark.read.csv(
    "data/user_role_assignments.csv",
    header=True,
    inferSchema=True
)

access_data = (
    assignments
    .join(users, "User_ID", "left")
    .join(roles, "Role_ID", "left")
)

dormant_accounts = access_data.filter(
    (F.col("Account_Status") == "Active")
    & (
        F.datediff(
            F.current_date(),
            F.to_date("Last_Login_Date")
        ) > 90
    )
)

terminated_active_accounts = access_data.filter(
    (F.col("Employment_Status") == "Terminated")
    & (F.col("Account_Status") == "Active")
)

excessive_privileges = access_data.filter(
    (F.col("Job_Level").isin("Intern", "Associate", "Analyst"))
    & (F.col("Privilege_Level") == "Administrator")
)
Risk-Scoring Methodology

Each access exception is assigned a weighted score.

Risk Condition	Score
Terminated employee with active account	40
Critical SoD conflict	35–40
Administrator privilege	25
Dormant active account	20
Missing approval	15
Temporary access without expiry	10
Missing manager or owner	10
Self-approved access	15
Risk Classification
Total Score	Risk Level
70 and above	Critical
50–69	High
25–49	Medium
Below 25	Low

Example calculation:

Total Risk Score =
Dormant Account Score
+ Employment Status Score
+ SoD Conflict Score
+ Privilege Score
+ Approval Risk Score
Power BI Dashboard Design
Page 1: Access Risk Overview

Recommended visuals:

Total active users
Total flagged users
Critical-risk users
Dormant active accounts
Terminated users with active access
SoD conflict count
Excessive privilege count
Access compliance percentage
Exceptions by department
Risk severity distribution
Page 2: Segregation-of-Duties Analysis

Recommended visuals:

SoD conflict matrix
Conflicts by business process
Conflicts by department
Most common conflict combinations
Users with multiple conflicts
Severity distribution
Top critical-risk users
Page 3: Privileged Access Review

Recommended visuals:

Users by privilege level
Administrator roles by department
Junior employees with administrator access
Dormant privileged accounts
Privileged roles without expiry dates
Privilege level versus job level
High-risk role assignments
Page 4: Remediation Tracker

Recommended columns:

User ID
Employee name
Department
Exception type
Role
Conflicting permissions
Risk score
Risk level
Recommended action
Remediation owner
Due date
Current status
Sample DAX Measures
Total Flagged Users
Total Flagged Users =
DISTINCTCOUNT(Access_Exceptions[User_ID])
Critical-Risk Users
Critical Risk Users =
CALCULATE(
    DISTINCTCOUNT(Access_Exceptions[User_ID]),
    Access_Exceptions[Risk_Level] = "Critical"
)
Access Compliance Percentage
Access Compliance % =
DIVIDE(
    [Total Active Users] - [Total Flagged Users],
    [Total Active Users],
    0
)
SoD Conflict Count
SoD Conflict Count =
CALCULATE(
    COUNTROWS(Access_Exceptions),
    Access_Exceptions[Exception_Type] = "SoD Conflict"
)
Recommended Remediation Actions
Risk Finding	Recommended Action
Dormant active account	Suspend access and obtain manager confirmation
Terminated employee access	Disable the account immediately
SoD conflict	Remove one conflicting permission
Excessive administrator access	Reduce access to the minimum required level
Missing approval	Obtain retrospective approval or revoke access
Self-approved request	Reassign approval to an independent manager
Temporary access without expiry	Add expiry date and automate removal
Shared account	Assign named ownership or replace with individual accounts
Generic administrator account	Restrict usage and enable privileged-session monitoring
Project Folder Structure
IT-Access-Control-SoD-Risk-Review/
│
├── data/
│   ├── users.csv
│   ├── roles.csv
│   ├── permissions.csv
│   ├── role_permission_mapping.csv
│   ├── user_role_assignments.csv
│   ├── sod_conflict_matrix.csv
│   └── shared_accounts.csv
│
├── notebooks/
│   ├── data_validation.ipynb
│   ├── access_control_testing.ipynb
│   └── risk_scoring.ipynb
│
├── sql/
│   ├── access_control_tests.sql
│   ├── sod_conflict_detection.sql
│   └── exception_summary.sql
│
├── pyspark/
│   └── access_review_pipeline.py
│
├── powerbi/
│   └── access_risk_dashboard.pbix
│
├── output/
│   ├── access_exceptions.csv
│   ├── user_risk_summary.csv
│   └── remediation_tracker.csv
│
├── documentation/
│   ├── control_testing_methodology.md
│   └── remediation_recommendations.md
│
└── README.md
Expected Project Outputs

The final solution should produce:

Consolidated access-exception table
User-level risk summary
SoD conflict report
Dormant-account report
Excessive-privilege report
Approval-control exception report
Shared-account risk report
Remediation tracking table
Power BI access-risk dashboard
Audit-style findings report
Key Skills Demonstrated
SQL joins, filters, aggregations, and exception testing
PySpark transformations and scalable rule execution
Python-based rule and risk-scoring logic
Data validation and reconciliation
Segregation-of-Duties analysis
Identity and access management concepts
Internal audit and risk-control testing
Power BI dashboard development
Root-cause and exception analysis
Audit documentation and remediation planning
Business Value

This project demonstrates how automated access analytics can help organizations:

Reduce unauthorized-access risk
Identify fraud-enabling access combinations
Improve access-governance processes
Strengthen internal controls
Support audit and compliance reviews
Reduce manual user-access-review effort
Prioritize remediation using risk-based scoring
Future Enhancements

Potential future improvements include:

Integration with Active Directory or identity-management systems
Manager-based access certification workflow
Role-mining and peer-group analysis
Machine learning for anomalous-access detection
Automated email notifications for critical exceptions
Historical access-change tracking
Privileged-user activity monitoring
ServiceNow or Jira remediation integration
Row-level security in Power BI
Scheduled Databricks pipeline execution
Author

Krishna Rathi

Data Analyst | SQL | Python | PySpark | Power BI | Risk Analytics

Disclaimer

This project uses synthetic data created for educational and portfolio purposes. It does not contain real employee, company, or access-control information.
