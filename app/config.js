// Fill these in after creating the AWS resources.
window.APP_CONFIG = {
  region: "us-east-1",

  // S3 bucket name (Step 1)
  bucket: "aws-hw2-liron",

  // Cognito domain, e.g. "https://us-east-1abcd1234.auth.us-east-1.amazoncognito.com" (Step 3)
  cognitoDomain: "https://us-east-13wimwexuf.auth.us-east-1.amazoncognito.com",

  // Cognito app client ID (Step 3)
  clientId: "4ib8gcv17a1b6t61bg9fv64l2p",

  // Where Cognito sends the user back after login/logout.
  // Must exactly match a callback / sign-out URL configured in the Cognito app client.
  redirectUri: window.location.origin + "/",
};
