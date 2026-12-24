"""Parsers for Terraform/OpenTofu plan JSON files."""

from planreach.parsers.terraform_aws import ParsedPlanPair, load_terraform_plans, parse_plan_dicts

__all__ = ["ParsedPlanPair", "load_terraform_plans", "parse_plan_dicts"]
