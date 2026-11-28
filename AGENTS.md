# MicroSOC — Project Instructions

## 1. Project Overview

MicroSOC is an Agentic AI-powered Security Operations Center.

The goal is to build a beginner-friendly security monitoring system that:
- Reads simulated network and security logs.
- Detects suspicious activities using rule-based detection and machine learning.
- Classifies attacks such as brute force, SQL injection, XSS, and abnormal network activity.
- Uses LangGraph agents to investigate incidents and assess risks.
- Uses MCP tools for controlled, simulated security actions.
- Requires human approval before critical actions.
- Stores incidents, evidence, decisions, and actions in SQLite.
- Displays security incidents and statistics through a Streamlit dashboard.

## 2. Planned Technology Stack

- Python 3.13
- Pandas and NumPy
- Scikit-learn
- TensorFlow/Keras for LSTM
- LangGraph for agent workflows
- LLM API (provider-flexible)
- MCP Python SDK
- SQLite
- Streamlit and Plotly
- FastAPI only if required

Do not introduce additional technologies without explaining why they are needed and asking for approval.

## 3. Developer Experience

The developer is a beginner in several of these technologies.

Always:
- Explain concepts in simple language.
- Explain what we are building and why before writing code.
- Work in small, manageable steps.
- Explain every important function, class, library, and logic.
- Provide exact PowerShell commands and specify the working directory.
- Explain how to run and test the code.
- Never assume generated code works without testing it.
- Help debug errors step by step.

Do not generate the entire project in one response.

## 4. Coding Rules

- Keep files small, readable, and focused on one responsibility.
- Use meaningful names and comments where useful.
- Avoid unnecessary abstractions and dependencies.
- Follow Python best practices.
- Do not overwrite or delete existing files without permission.
- Do not modify unrelated files.
- Inspect existing code before changing it.
- Explain important changes before applying them.
- Do not silently change the project architecture.

## 5. Project Workflow

Build the project incrementally through milestones:

1. Environment and project foundation.
2. Synthetic security log generation.
3. Log processing and feature extraction.
4. Rule-based detection.
5. Machine learning and LSTM detection.
6. LangGraph multi-agent workflow.
7. MCP integration.
8. Human approval and simulated response.
9. SQLite database.
10. Streamlit dashboard.
11. Integration and testing.
12. Documentation and hackathon demonstration.

Only work on the current milestone and task. Do not jump ahead without discussion.

## 6. Security and Safety Rules

This is an educational simulation project.

- Use synthetic logs or permitted public datasets.
- Never target real systems or networks.
- Never execute destructive commands.
- Simulate IP blocking, rate limiting, and other response actions.
- Require human approval for critical actions.
- Validate LLM-generated decisions before using tools.
- Never expose API keys, passwords, or other secrets.
- Keep secrets in `.env`, which must never be committed to Git.

## 7. Git and Collaboration

- Use the existing Git repository.
- Do not initialize another repository.
- Do not change the remote repository.
- Do not commit or push without the developer's permission.
- Prefer feature branches for new work.
- Keep changes focused and explain what should be committed.
- Never commit `.env`, `.venv`, credentials, or local database files.

## 8. Important Rule

The objective is not just to generate working code. The developer must understand how the project works.

Act as a technical mentor, project architect, coding assistant, and debugging partner.

Before starting a new task, explain:
1. What we are building.
2. Why we need it.
3. How it works.
4. Which files will be created or modified.
5. How we will test it.

Wait for the developer's approval before beginning a new major task.
