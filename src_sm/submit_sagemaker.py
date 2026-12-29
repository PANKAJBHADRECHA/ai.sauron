#!/usr/bin/env python3
"""Submit the SageMaker LoRA training job (profile sagemaker-lora-submit, us-east-1)."""
import argparse, boto3, sagemaker
from sagemaker.pytorch import PyTorch

BUCKET = "YOUR-SAGEMAKER-BUCKET"
PFX = "lora-training"
ROLE = "arn:aws:iam::YOUR_ACCOUNT_ID:role/sagemaker-lora-execution"

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=float, default=2.0)
    ap.add_argument("--instance", default="ml.g5.2xlarge")
    ap.add_argument("--wait", action="store_true")
    a = ap.parse_args()

    boto = boto3.Session(profile_name="sagemaker-lora-submit", region_name="us-east-1")
    sess = sagemaker.Session(boto_session=boto, default_bucket=BUCKET)

    est = PyTorch(
        entry_point="train_sm.py",
        source_dir="src_sm",                 # includes requirements.txt (auto-installed)
        role=ROLE,
        instance_type=a.instance,
        instance_count=1,
        framework_version="2.3.0",
        py_version="py311",
        base_job_name="lora-sys",            # job name starts with lora- (scoped)
        output_path=f"s3://{BUCKET}/{PFX}/outputs",   # plural: submitter key can GetObject here
        code_location=f"s3://{BUCKET}/{PFX}/inputs",
        hyperparameters={"epochs": a.epochs, "bsz": 2, "grad_accum": 8, "rank": 16},
        max_run=3 * 60 * 60,
        disable_profiler=True,
        debugger_hook_config=False,          # no debug-output S3 writes
        keep_alive_period_in_seconds=0,
        sagemaker_session=sess,
    )
    est.fit({"train": f"s3://{BUCKET}/{PFX}/data"}, wait=a.wait)
    print("JOB_NAME:", est.latest_training_job.name)
    print("OUTPUT:", f"s3://{BUCKET}/{PFX}/outputs/{est.latest_training_job.name}/output/model.tar.gz")

if __name__ == "__main__":
    main()
