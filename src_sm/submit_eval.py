#!/usr/bin/env python3
"""Submit the SageMaker EVALUATION job (native PEFT inference, no local serving).
Profile sagemaker-lora-submit, us-east-1. The adapter is fetched from S3 inside the job."""
import argparse, boto3, sagemaker
from sagemaker.pytorch import PyTorch

BUCKET = "YOUR-SAGEMAKER-BUCKET"
PFX = "lora-training"
ROLE = "arn:aws:iam::YOUR_ACCOUNT_ID:role/sagemaker-lora-execution"
DEFAULT_ADAPTER = f"s3://{BUCKET}/{PFX}/outputs/lora-sys-2026-12-28-16-57-27-937/output/model.tar.gz"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter_s3", default=DEFAULT_ADAPTER)
    ap.add_argument("--instance", default="ml.g5.2xlarge")
    ap.add_argument("--steps", type=int, default=8)
    ap.add_argument("--repeats", type=int, default=3)
    ap.add_argument("--wait", action="store_true")
    a = ap.parse_args()

    boto = boto3.Session(profile_name="sagemaker-lora-submit", region_name="us-east-1")
    sess = sagemaker.Session(boto_session=boto, default_bucket=BUCKET)

    est = PyTorch(
        entry_point="eval_sm.py",
        source_dir="src_sm",
        role=ROLE,
        instance_type=a.instance,
        instance_count=1,
        framework_version="2.3.0",
        py_version="py311",
        base_job_name="lora-eval",
        output_path=f"s3://{BUCKET}/{PFX}/outputs",
        code_location=f"s3://{BUCKET}/{PFX}/inputs",
        hyperparameters={"adapter_s3": a.adapter_s3, "steps": a.steps, "repeats": a.repeats},
        max_run=60 * 60,
        disable_profiler=True,
        debugger_hook_config=False,
        keep_alive_period_in_seconds=0,
        sagemaker_session=sess,
    )
    est.fit(wait=a.wait)                       # no input channel; adapter pulled via boto3 in-job
    print("JOB_NAME:", est.latest_training_job.name)
    print("OUTPUT:", f"s3://{BUCKET}/{PFX}/outputs/{est.latest_training_job.name}/output/model.tar.gz")

if __name__ == "__main__":
    main()
